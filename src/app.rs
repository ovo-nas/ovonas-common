//! 应用商店部署契约：项目名映射、操作摘要与 Compose 安全子集校验。
//!
//! Catalog 内容默认不可信：安装/更新必须经过这里的阻断式白名单校验，Core 与
//! Helper 各自独立调用同一实现；`app_action_digest` 绑定具体 Compose 内容哈希
//! 与元数据，避免“授权预览 A、部署 B”。
//!
//! v1 只支持单 Compose 文件、字面量配置与命名卷；商店应用严格拒绝 bind mount，
//! 通用 Compose 仅允许位于受控存储根目录（用户个人 UUID 目录）内的绝对路径
//! bind mount。两者都拒绝特权模式、host 网络/PID/IPC、cap_add、devices、
//! build、env_file 及变量占位。

use std::collections::HashSet;

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::error::{Problem, codes};
use crate::rpc::{OperationKind, operation_digest};

/// 商店应用 Compose 项目名前缀：与用户自建项目隔离。
pub const APP_PROJECT_PREFIX: &str = "ovonas-app-";
/// 单份 Compose 最大字节数。
pub const COMPOSE_MAX_BYTES: usize = 131_072;

fn rejected(message: impl Into<String>) -> Problem {
    Problem::new(codes::APP_COMPOSE_REJECTED, message)
}

/// 稳定的 Compose 项目名：不超过 32 个字符，满足 Helper 项目名校验。
#[must_use]
pub fn app_project_name(app_id: &str) -> Option<String> {
    if !safe_app_id(app_id) {
        return None;
    }
    let hex = sha256_hex(app_id);
    Some(format!("{APP_PROJECT_PREFIX}{}", &hex[..12]))
}

/// Catalog 应用 id 的稳定格式。
#[must_use]
pub fn safe_app_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.chars().all(|ch| {
            ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '-' | '_' | '.')
        })
}

/// 票据目标：`app:<app_id>`。
#[must_use]
pub fn app_action_target(app_id: &str) -> String {
    format!("app:{app_id}")
}

/// 安装/更新的规范化计划（空元数据用空字符串，前后端保持一致）。
#[must_use]
pub fn app_deploy_plan(
    action: &str,
    app_id: &str,
    version: Option<&str>,
    repository: Option<&str>,
    commit: Option<&str>,
    compose_sha256: &str,
) -> Value {
    json!({
        "action": action,
        "app_id": app_id,
        "version": version.unwrap_or(""),
        "repository": repository.unwrap_or(""),
        "commit": commit.unwrap_or(""),
        "compose_sha256": compose_sha256,
    })
}

/// 卸载的规范化计划。
#[must_use]
pub fn app_uninstall_plan(app_id: &str, project: &str) -> Value {
    json!({
        "action": "uninstall",
        "app_id": app_id,
        "project": project,
    })
}

/// 安装摘要。
#[must_use]
pub fn app_install_digest(
    app_id: &str,
    version: Option<&str>,
    repository: Option<&str>,
    commit: Option<&str>,
    compose_sha256: &str,
) -> String {
    operation_digest(
        OperationKind::AppInstall,
        &app_action_target(app_id),
        &app_deploy_plan(
            "install",
            app_id,
            version,
            repository,
            commit,
            compose_sha256,
        ),
    )
}

/// 更新摘要。
#[must_use]
pub fn app_update_digest(
    app_id: &str,
    version: Option<&str>,
    repository: Option<&str>,
    commit: Option<&str>,
    compose_sha256: &str,
) -> String {
    operation_digest(
        OperationKind::AppUpdate,
        &app_action_target(app_id),
        &app_deploy_plan(
            "update",
            app_id,
            version,
            repository,
            commit,
            compose_sha256,
        ),
    )
}

/// 卸载摘要。
#[must_use]
pub fn app_uninstall_digest(app_id: &str, project: &str) -> String {
    operation_digest(
        OperationKind::AppUninstall,
        &app_action_target(app_id),
        &app_uninstall_plan(app_id, project),
    )
}

/// SHA-256 小写十六进制。
#[must_use]
pub fn sha256_hex(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hex(&hasher.finalize())
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// 校验单份 Compose 是否属于安全子集；商店应用使用此严格实现（只允许命名卷，
/// 拒绝一切 bind mount）。
///
/// 失败时返回 `app.compose_rejected`。
pub fn validate_compose_subset(compose: &str) -> Result<(), Problem> {
    validate_compose_subset_with_bind_roots(compose, &[]).map(|_| ())
}

/// 校验通用 Compose：在严格安全子集基础上，允许绝对路径 bind mount，但仅当
/// 词法规范化后的源路径位于 `bind_roots` 中某个受控根目录之内或与根相等。
///
/// `bind_roots` 为空时与 [`validate_compose_subset`] 一样拒绝任何 bind mount。
/// 失败时返回 `app.compose_rejected`。
pub fn validate_compose_subset_with_bind_roots(
    compose: &str,
    bind_roots: &[String],
) -> Result<(), Problem> {
    validate_compose_subset_with_bind_roots_collect(compose, bind_roots).map(|_| ())
}

/// 同 [`validate_compose_subset_with_bind_roots`]，但返回通过词法校验的 bind
/// source 规范绝对路径列表，供 Helper 做文件系统级（canonicalize/属主）复验。
pub fn validate_compose_subset_with_bind_roots_collect(
    compose: &str,
    bind_roots: &[String],
) -> Result<Vec<String>, Problem> {
    if compose.trim().is_empty() {
        return Err(rejected("Compose 内容不能为空"));
    }
    if compose.len() > COMPOSE_MAX_BYTES {
        return Err(rejected("Compose 内容超过 128 KiB 上限"));
    }
    if compose.contains('\0') {
        return Err(rejected("Compose 内容包含 NUL 字符"));
    }
    if has_variable_placeholder(compose) {
        return Err(rejected("不允许使用 $VAR / ${VAR} 环境变量占位"));
    }
    let root: serde_yaml::Value = serde_yaml::from_str(compose)
        .map_err(|error| rejected(format!("Compose 不是合法 YAML：{error}")))?;
    // YAML 双引号转义（如 "\u0024{HOME}"）可让原文扫描漏掉 `$`；解析后统一拒绝任何 `$`。
    // 同时拒绝任意 YAML Tagged 值，避免 `!tag "\u0024{HOME}"` 或 `!reset` 之类的标签
    // 让访问器解包后绕过安全子集检查。
    check_no_interpolation(&root)?;
    let root_map = root
        .as_mapping()
        .ok_or_else(|| rejected("Compose 顶层必须是映射"))?;
    let mut services = None;
    for (key, value) in root_map {
        let key = key
            .as_str()
            .ok_or_else(|| rejected("Compose 顶层键必须是字符串"))?;
        match key {
            "services" => services = Some(value),
            "volumes" => {}
            "version" => {
                if !value.is_string() && !value.is_number() {
                    return Err(rejected("Compose version 必须是标量"));
                }
            }
            other => return Err(rejected(format!("不支持的顶层字段：{other}"))),
        }
    }
    let declared_volumes =
        parse_named_volumes(root_map.get(serde_yaml::Value::String("volumes".to_owned())))?;
    let normalized_roots: Vec<String> = bind_roots
        .iter()
        .filter_map(|root| normalize_absolute_root(root))
        .collect();
    let services = services.ok_or_else(|| rejected("Compose 缺少 services"))?;
    let mut bind_sources = Vec::new();
    validate_services(
        services,
        &declared_volumes,
        &normalized_roots,
        &mut bind_sources,
    )?;
    Ok(bind_sources)
}

/// 词法规范化受控 bind root：必须是绝对路径，禁止 `.`/`..`/空组件/控制字符/冒号；
/// 去掉尾随 `/`（`/` 本身返回 `None`，不能作为受控根）。
#[must_use]
pub fn normalize_absolute_root(raw: &str) -> Option<String> {
    normalize_compose_path(raw, true)
}

fn normalize_bind_source(raw: &str) -> Option<String> {
    normalize_compose_path(raw, false)
}

fn normalize_compose_path(raw: &str, allow_trailing_slash: bool) -> Option<String> {
    if !raw.starts_with('/') {
        return None;
    }
    if raw.contains('\0') || raw.chars().any(char::is_control) || raw.contains(':') {
        return None;
    }
    let trimmed = if allow_trailing_slash {
        raw.trim_end_matches('/')
    } else {
        if raw.ends_with('/') {
            return None;
        }
        raw
    };
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for part in trimmed.split('/').skip(1) {
        if part.is_empty() || part == "." || part == ".." {
            return None;
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return None;
    }
    Some(format!("/{}", parts.join("/")))
}

fn path_within_root(path: &str, root: &str) -> bool {
    path == root
        || path
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn check_no_interpolation(value: &serde_yaml::Value) -> Result<(), Problem> {
    match value {
        serde_yaml::Value::String(text) => {
            if text.contains('$') {
                return Err(rejected(
                    "Compose 标量不允许包含 $（包括 YAML 转义后的变量占位/插值）",
                ));
            }
            Ok(())
        }
        serde_yaml::Value::Mapping(map) => {
            for (key, item) in map {
                check_no_interpolation(key)?;
                check_no_interpolation(item)?;
            }
            Ok(())
        }
        serde_yaml::Value::Sequence(items) => {
            for item in items {
                check_no_interpolation(item)?;
            }
            Ok(())
        }
        serde_yaml::Value::Tagged(_) => Err(rejected(
            "Compose 不允许 YAML Tagged 值（禁止用标签绕过变量/字段检查）",
        )),
        _ => Ok(()),
    }
}

fn has_variable_placeholder(compose: &str) -> bool {
    let bytes = compose.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'$' && index + 1 < bytes.len() {
            let next = bytes[index + 1];
            if next == b'{' || next == b'_' || next.is_ascii_alphabetic() || next.is_ascii_digit() {
                return true;
            }
        }
        index += 1;
    }
    false
}

fn parse_named_volumes(value: Option<&serde_yaml::Value>) -> Result<HashSet<String>, Problem> {
    let mut out = HashSet::new();
    let Some(value) = value else {
        return Ok(out);
    };
    let map = value
        .as_mapping()
        .ok_or_else(|| rejected("Compose volumes 必须是命名卷映射"))?;
    for (key, config) in map {
        let name = key.as_str().ok_or_else(|| rejected("卷名必须是字符串"))?;
        if !valid_volume_name(name) {
            return Err(rejected(format!("卷名不合法：{name}")));
        }
        match config {
            serde_yaml::Value::Null => {}
            serde_yaml::Value::Mapping(inner) if inner.is_empty() => {}
            _ => {
                return Err(rejected(format!(
                    "卷 {name} 只允许空配置（禁止 bind/device/driver_opts）"
                )));
            }
        }
        out.insert(name.to_owned());
    }
    Ok(out)
}

fn valid_volume_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphanumeric())
        && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
}

fn validate_services(
    value: &serde_yaml::Value,
    declared_volumes: &HashSet<String>,
    bind_roots: &[String],
    bind_sources: &mut Vec<String>,
) -> Result<(), Problem> {
    let services = value
        .as_mapping()
        .ok_or_else(|| rejected("Compose services 必须是映射"))?;
    if services.is_empty() || services.len() > 20 {
        return Err(rejected("services 数量必须在 1–20 之间"));
    }
    let mut names = HashSet::new();
    for (key, _) in services {
        let name = key.as_str().ok_or_else(|| rejected("服务名必须是字符串"))?;
        if !valid_service_name(name) {
            return Err(rejected(format!("服务名不合法：{name}")));
        }
        names.insert(name.to_owned());
    }
    for (key, service) in services {
        let name = key.as_str().unwrap_or_default();
        let map = service
            .as_mapping()
            .ok_or_else(|| rejected(format!("服务 {name} 必须是映射")))?;
        let mut has_image = false;
        for (field, value) in map {
            let field = field
                .as_str()
                .ok_or_else(|| rejected("服务字段名必须是字符串"))?;
            match field {
                "image" => {
                    let image = value
                        .as_str()
                        .ok_or_else(|| rejected("image 必须是字符串"))?;
                    validate_image(image)?;
                    has_image = true;
                }
                "container_name" => {
                    // 避免跨应用/手工容器抢占同一用户命名空间里的全局容器名。
                    return Err(rejected(
                        "不允许指定 container_name（由 Compose 项目自动命名）",
                    ));
                }
                "restart" => validate_restart(value)?,
                "command" | "entrypoint" => validate_command(value)?,
                "environment" => validate_environment(value)?,
                "ports" => validate_ports(value)?,
                "volumes" => {
                    validate_service_volumes(value, declared_volumes, bind_roots, bind_sources)?
                }
                "labels" => validate_labels(value)?,
                "depends_on" => validate_depends_on(value, &names)?,
                other => {
                    return Err(rejected(format!(
                        "服务 {name} 使用了不在安全子集内的字段：{other}"
                    )));
                }
            }
        }
        if !has_image {
            return Err(rejected(format!("服务 {name} 缺少 image")));
        }
    }
    Ok(())
}

fn valid_service_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_lowercase() || first.is_ascii_digit())
        && chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '_' | '-'))
}

fn validate_image(image: &str) -> Result<(), Problem> {
    if image.is_empty() || image.len() > 256 {
        return Err(rejected("image 不能为空且不超过 256 字符"));
    }
    if image.contains("..")
        || !image
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '/' | ':' | '@'))
    {
        return Err(rejected("image 引用包含非法字符"));
    }
    if image.starts_with('/') || image.starts_with('.') || image.starts_with('-') {
        return Err(rejected("image 引用格式不合法"));
    }
    Ok(())
}

fn validate_restart(value: &serde_yaml::Value) -> Result<(), Problem> {
    let text = value
        .as_str()
        .ok_or_else(|| rejected("restart 必须是字符串"))?;
    let ok = match text.split_once(':') {
        Some(("on-failure", count)) => count
            .parse::<u32>()
            .map(|value| value <= 100)
            .unwrap_or(false),
        Some(_) => false,
        None => matches!(text, "no" | "always" | "unless-stopped" | "on-failure"),
    };
    if !ok {
        return Err(rejected(format!("restart 策略不允许：{text}")));
    }
    Ok(())
}

fn validate_command(value: &serde_yaml::Value) -> Result<(), Problem> {
    match value {
        serde_yaml::Value::String(text) if text.len() <= 4096 => Ok(()),
        serde_yaml::Value::Sequence(items) if items.len() <= 64 => {
            for item in items {
                if !matches!(
                    item,
                    serde_yaml::Value::String(_)
                        | serde_yaml::Value::Number(_)
                        | serde_yaml::Value::Bool(_)
                ) {
                    return Err(rejected("command/entrypoint 数组元素必须是标量"));
                }
            }
            Ok(())
        }
        _ => Err(rejected("command/entrypoint 只允许字符串或标量数组")),
    }
}

fn validate_environment(value: &serde_yaml::Value) -> Result<(), Problem> {
    match value {
        serde_yaml::Value::Mapping(map) => {
            if map.len() > 128 {
                return Err(rejected("environment 条目过多"));
            }
            for (key, item) in map {
                let key = key
                    .as_str()
                    .ok_or_else(|| rejected("environment 键必须是字符串"))?;
                if !valid_env_key(key) {
                    return Err(rejected(format!("环境变量名不合法：{key}")));
                }
                if !matches!(
                    item,
                    serde_yaml::Value::String(_)
                        | serde_yaml::Value::Number(_)
                        | serde_yaml::Value::Bool(_)
                ) {
                    return Err(rejected(
                        "environment 值必须是标量（禁止 null 透传宿主环境）",
                    ));
                }
            }
            Ok(())
        }
        serde_yaml::Value::Sequence(items) => {
            if items.len() > 128 {
                return Err(rejected("environment 条目过多"));
            }
            for item in items {
                let text = item
                    .as_str()
                    .ok_or_else(|| rejected("environment 列表项必须是 KEY=VALUE 字符串"))?;
                let Some((key, _)) = text.split_once('=') else {
                    return Err(rejected(
                        "environment 列表项必须是 KEY=VALUE（禁止透传宿主环境）",
                    ));
                };
                if !valid_env_key(key) {
                    return Err(rejected(format!("环境变量名不合法：{key}")));
                }
            }
            Ok(())
        }
        _ => Err(rejected("environment 必须是映射或 KEY=VALUE 列表")),
    }
}

fn valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn validate_ports(value: &serde_yaml::Value) -> Result<(), Problem> {
    let items = value
        .as_sequence()
        .ok_or_else(|| rejected("ports 必须是短格式字符串数组"))?;
    if items.len() > 64 {
        return Err(rejected("ports 条目过多"));
    }
    for item in items {
        let text = item
            .as_str()
            .ok_or_else(|| rejected("ports 每项必须是字符串"))?;
        validate_port(text)?;
    }
    Ok(())
}

fn validate_port(text: &str) -> Result<(), Problem> {
    if text.len() > 64 || text.chars().any(char::is_whitespace) {
        return Err(rejected("端口映射格式不合法"));
    }
    let (mapping, proto) = match text.split_once('/') {
        Some((mapping, proto)) => (mapping, proto),
        None => (text, "tcp"),
    };
    if !matches!(proto, "tcp" | "udp") {
        return Err(rejected("端口协议只允许 tcp/udp"));
    }
    let parts: Vec<&str> = mapping.split(':').collect();
    let (host, container) = match parts.as_slice() {
        [host, container] => (*host, *container),
        [ip, host, container] => {
            if ip.is_empty()
                || !ip
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | ':'))
            {
                return Err(rejected("端口绑定地址不合法"));
            }
            (*host, *container)
        }
        _ => return Err(rejected("端口映射只允许 [IP:]宿主端口:容器端口")),
    };
    let host: u16 = host.parse().map_err(|_| rejected("宿主端口必须是数字"))?;
    let container: u16 = container
        .parse()
        .map_err(|_| rejected("容器端口必须是数字"))?;
    if host < 1024 {
        return Err(rejected(
            "宿主端口必须 ≥ 1024（rootless 容器不能绑定特权端口）",
        ));
    }
    if container == 0 {
        return Err(rejected("容器端口不能为 0"));
    }
    Ok(())
}

fn validate_service_volumes(
    value: &serde_yaml::Value,
    declared_volumes: &HashSet<String>,
    bind_roots: &[String],
    bind_sources: &mut Vec<String>,
) -> Result<(), Problem> {
    let items = value
        .as_sequence()
        .ok_or_else(|| rejected("volumes 必须是命名卷挂载数组"))?;
    if items.len() > 32 {
        return Err(rejected("volumes 条目过多"));
    }
    for item in items {
        let text = item
            .as_str()
            .ok_or_else(|| rejected("volumes 每项必须是 source:target[:mode] 字符串"))?;
        let parts: Vec<&str> = text.split(':').collect();
        if parts.len() < 2 || parts.len() > 3 {
            return Err(rejected(
                "volumes 只允许 source:target[:ro|rw]（bind source 不能包含冒号）",
            ));
        }
        let source = parts[0];
        let target = parts[1];
        if source.is_empty() {
            return Err(rejected("只允许命名卷，禁止宿主机 bind mount"));
        }
        if source.starts_with('/') {
            if source.contains(':') {
                return Err(rejected("bind mount 源路径不能包含冒号"));
            }
            if bind_roots.is_empty() {
                return Err(rejected("只允许命名卷，禁止宿主机 bind mount"));
            }
            let normalized = normalize_bind_source(source).ok_or_else(|| {
                rejected("bind mount 源路径必须是不含 .、..、空组件、冒号或控制字符的规范绝对路径")
            })?;
            if !bind_roots
                .iter()
                .any(|root| path_within_root(&normalized, root))
            {
                return Err(rejected("bind mount 源路径不在允许的受控存储目录内"));
            }
            bind_sources.push(normalized);
        } else {
            if source.starts_with('.')
                || source.starts_with('~')
                || source.contains('/')
                || source.contains('\\')
                || source.contains(':')
            {
                return Err(rejected("只允许命名卷，禁止宿主机 bind mount"));
            }
            if !declared_volumes.contains(source) {
                return Err(rejected(format!("卷 {source} 未在顶层 volumes 中声明")));
            }
        }
        if !target.starts_with('/') || target.split('/').any(|part| part == "..") {
            return Err(rejected("容器内挂载路径必须是绝对路径且不含 .."));
        }
        if let Some(mode) = parts.get(2)
            && !matches!(*mode, "ro" | "rw")
        {
            return Err(rejected("卷挂载模式只允许 ro/rw"));
        }
    }
    Ok(())
}

fn reserved_label(key: &str) -> bool {
    key.starts_with("ovonas.")
        || key.starts_with("io.podman.")
        || key.starts_with("com.docker.compose.")
        || key.starts_with("io.containers.")
        || key.starts_with("com.redhat.")
}

fn validate_labels(value: &serde_yaml::Value) -> Result<(), Problem> {
    match value {
        serde_yaml::Value::Mapping(map) => {
            if map.len() > 64 {
                return Err(rejected("labels 条目过多"));
            }
            for (key, item) in map {
                let key = key
                    .as_str()
                    .ok_or_else(|| rejected("labels 键必须是字符串"))?;
                if reserved_label(key) {
                    return Err(rejected("labels 不允许使用运行时/ovoNAS 保留前缀"));
                }
                if !matches!(
                    item,
                    serde_yaml::Value::String(_)
                        | serde_yaml::Value::Number(_)
                        | serde_yaml::Value::Bool(_)
                ) {
                    return Err(rejected("labels 值必须是标量"));
                }
            }
            Ok(())
        }
        serde_yaml::Value::Sequence(items) => {
            if items.len() > 64 {
                return Err(rejected("labels 条目过多"));
            }
            for item in items {
                let text = item
                    .as_str()
                    .ok_or_else(|| rejected("labels 列表项必须是 KEY=VALUE 字符串"))?;
                let key = text.split_once('=').map_or(text, |(key, _)| key);
                if reserved_label(key) {
                    return Err(rejected("labels 不允许使用运行时/ovoNAS 保留前缀"));
                }
            }
            Ok(())
        }
        _ => Err(rejected("labels 必须是映射或列表")),
    }
}

fn validate_depends_on(
    value: &serde_yaml::Value,
    service_names: &HashSet<String>,
) -> Result<(), Problem> {
    let items = value
        .as_sequence()
        .ok_or_else(|| rejected("depends_on 只允许服务名列表"))?;
    if items.len() > 20 {
        return Err(rejected("depends_on 条目过多"));
    }
    for item in items {
        let name = item
            .as_str()
            .ok_or_else(|| rejected("depends_on 项必须是服务名"))?;
        if !service_names.contains(name) {
            return Err(rejected(format!("depends_on 引用了未知服务：{name}")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
services:
  app:
    image: docker.io/library/nginx:1.27
    ports:
      - "8080:80"
    environment:
      TZ: UTC
    volumes:
      - data:/usr/share/nginx/html:ro
    restart: unless-stopped
  db:
    image: docker.io/library/postgres:16
    environment:
      - POSTGRES_PASSWORD=literal
    volumes:
      - data:/var/lib/postgresql/data
    restart: on-failure:3
volumes:
  data:
"#;

    #[test]
    fn project_name_is_stable_and_safe() {
        let first = app_project_name("jellyfin").expect("name");
        assert_eq!(first, app_project_name("jellyfin").expect("name"));
        assert!(first.starts_with(APP_PROJECT_PREFIX));
        assert!(first.len() <= 32);
        assert!(
            first
                .chars()
                .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
        );
        assert!(app_project_name("Bad/ID").is_none());
    }

    #[test]
    fn valid_subset_passes() {
        validate_compose_subset(VALID).expect("valid");
    }

    #[test]
    fn dangerous_fields_are_rejected() {
        for bad in [
            "services:\n  a:\n    image: nginx\n    privileged: true\n",
            "services:\n  a:\n    image: nginx\n    network_mode: host\n",
            "services:\n  a:\n    image: nginx\n    pid: host\n",
            "services:\n  a:\n    image: nginx\n    cap_add: [NET_ADMIN]\n",
            "services:\n  a:\n    image: nginx\n    devices: [\"/dev/sda:/dev/sda\"]\n",
            "services:\n  a:\n    image: nginx\n    build: .\n",
            "services:\n  a:\n    image: nginx\n    env_file: .env\n",
            "services:\n  a:\n    image: nginx\n    volumes: [\"/etc:/host:ro\"]\n",
            "services:\n  a:\n    image: nginx\n    ports: [\"80:80\"]\n",
            "services:\n  a:\n    image: nginx:${TAG}\n",
            "services:\n  a:\n    image: nginx\n    environment:\n      K: \"\\u0024{HOME}\"\n",
            "services:\n  a:\n    image: nginx\n    command: [\"sh\", \"-c\", \"echo \\x24HOME\"]\n",
            "services:\n  a:\n    image: nginx\n    container_name: web\n",
            "services:\n  a:\n    image: nginx\n    labels: {\"ovonas.autostart\": \"true\"}\n",
            "services:\n  a:\n    image: nginx\n    unknown_field: x\n",
            "not_services: {}\n",
        ] {
            assert!(validate_compose_subset(bad).is_err(), "应拒绝：{bad}");
        }
    }

    #[test]
    fn dangerous_compose_variants_are_rejected() {
        for bad in [
            "services:\n  a:\n    image: nginx\n    privileged: true\n",
            "services:\n  a:\n    image: nginx\n    network_mode: host\n",
            "services:\n  a:\n    image: nginx\n    pid: host\n",
            "services:\n  a:\n    image: nginx\n    ipc: host\n",
            "services:\n  a:\n    image: nginx\n    cap_add: [SYS_ADMIN]\n",
            "services:\n  a:\n    image: nginx\n    devices: [\"/dev/sda:/dev/sda\"]\n",
            "services:\n  a:\n    image: nginx\n    security_opt: [\"seccomp:unconfined\"]\n",
            "services:\n  a:\n    image: nginx\n    build: .\n",
            "services:\n  a:\n    image: nginx\n    env_file: .env\n",
            "services:\n  a:\n    image: nginx\n    user: root\n",
            "services:\n  a:\n    image: nginx\n    user: \"0:0\"\n",
            "services:\n  a:\n    image: nginx\n    volumes: [\"/etc:/host:ro\"]\n",
            "services:\n  a:\n    image: nginx\n    volumes: [\"/home:/host:ro\"]\n",
            "services:\n  a:\n    image: nginx\n    volumes: [\"/mnt:/host:ro\"]\n",
            "services:\n  a:\n    image: nginx\n    volumes: [\"/var/lib/ovonas-runtime:/host:ro\"]\n",
            "services:\n  a:\n    image: nginx\n    volumes: [\"/var/run/docker.sock:/var/run/docker.sock\"]\n",
            "services:\n  a:\n    image: nginx\n    volumes: [\"./data:/data\"]\n",
            "services:\n  a:\n    image: nginx:${TAG}\n",
            "services:\n  a:\n    image: nginx\n    environment:\n      K: \"\\u0024{HOME}\"\n",
            "services:\n  a:\n    image: !custom \"nginx:\\u0024{HOME}\"\n",
            "services:\n  a:\n    image: nginx\n    environment:\n      K: !env \"\\u0024{HOME}\"\n",
        ] {
            assert!(validate_compose_subset(bad).is_err(), "应拒绝：{bad}");
        }
    }

    #[test]
    fn digest_changes_with_any_bound_field() {
        let base = app_install_digest("app", Some("1"), Some("repo"), Some("abc"), "sha");
        assert_ne!(
            base,
            app_install_digest("app2", Some("1"), Some("repo"), Some("abc"), "sha")
        );
        assert_ne!(
            base,
            app_install_digest("app", Some("2"), Some("repo"), Some("abc"), "sha")
        );
        assert_ne!(
            base,
            app_install_digest("app", Some("1"), Some("repo"), Some("abc"), "sha2")
        );
        assert_ne!(
            base,
            app_update_digest("app", Some("1"), Some("repo"), Some("abc"), "sha")
        );
    }

    const BIND_ROOT: &str = "/mnt/data/11111111-1111-4111-8111-111111111111";

    fn bind_compose(source: &str, target: &str, mode: &str) -> String {
        format!(
            "services:\n  app:\n    image: nginx:1.27\n    volumes:\n      - \"{source}:{target}:{mode}\"\n"
        )
    }

    #[test]
    fn bind_roots_allow_root_and_descendants_and_normalize_trailing_slash() {
        let roots = vec![BIND_ROOT.to_owned()];
        for source in [
            BIND_ROOT.to_owned(),
            format!("{BIND_ROOT}/docs"),
            format!("{BIND_ROOT}/a/b/c.txt"),
        ] {
            validate_compose_subset_with_bind_roots(&bind_compose(&source, "/data", "ro"), &roots)
                .unwrap_or_else(|error| panic!("应允许受控 bind mount {source}: {error}"));
        }
        // root 末尾 `/` 归一化后仍等价。
        let trailing = vec![format!("{BIND_ROOT}/")];
        validate_compose_subset_with_bind_roots(
            &bind_compose(&format!("{BIND_ROOT}/docs"), "/data", "rw"),
            &trailing,
        )
        .expect("尾随斜杠 root 应允许子路径");
        // 命名卷仍然允许。
        validate_compose_subset_with_bind_roots(VALID, &roots).expect("命名卷不受影响");
    }

    #[test]
    fn bind_roots_reject_outside_relative_traversal_and_prefix_collision() {
        let roots = vec![BIND_ROOT.to_owned()];
        for source in [
            "/etc/passwd".to_owned(),
            "/home/alice/data".to_owned(),
            "/mnt/other/data".to_owned(),
            "/mnt/data/22222222-2222-4222-8222-222222222222/data".to_owned(),
            format!("{BIND_ROOT}2/data"),
            format!("{BIND_ROOT}-evil/data"),
            format!("{BIND_ROOT}/../other/data"),
            format!("{BIND_ROOT}/docs/../file"),
            format!("{BIND_ROOT}//docs"),
            format!("{BIND_ROOT}/./docs"),
            format!("{BIND_ROOT}/"),
            "./data".to_owned(),
            "../data".to_owned(),
            "~/data".to_owned(),
            "relative/data".to_owned(),
        ] {
            let compose = bind_compose(&source, "/data", "ro");
            assert!(
                validate_compose_subset_with_bind_roots(&compose, &roots).is_err(),
                "应拒绝 bind source：{source}"
            );
        }
        // 含冒号 / 控制字符的源路径。
        assert!(
            validate_compose_subset_with_bind_roots(
                &bind_compose(&format!("{BIND_ROOT}/a:b"), "/data", "ro"),
                &roots
            )
            .is_err()
        );
        let control = format!(
            "services:\n  app:\n    image: nginx\n    volumes:\n      - \"{BIND_ROOT}/a\\tb:/data:ro\"\n"
        );
        assert!(validate_compose_subset_with_bind_roots(&control, &roots).is_err());
    }

    #[test]
    fn bind_roots_reject_bad_target_mode_and_root_lists() {
        let roots = vec![BIND_ROOT.to_owned()];
        for (target, mode) in [
            ("data", "ro"),
            ("/data/../etc", "ro"),
            ("/data", "z"),
            ("/data", "ro,rw"),
        ] {
            let compose = bind_compose(&format!("{BIND_ROOT}/docs"), target, mode);
            assert!(
                validate_compose_subset_with_bind_roots(&compose, &roots).is_err(),
                "应拒绝 target={target} mode={mode}"
            );
        }
        // 空 roots 拒绝任何 bind mount。
        let compose = bind_compose(&format!("{BIND_ROOT}/docs"), "/data", "ro");
        assert!(validate_compose_subset_with_bind_roots(&compose, &[]).is_err());
        // 非法 root（相对路径、..、根目录）不能授权 bind mount。
        for bad_root in ["", "/", "mnt/data", "/mnt/../etc", "/mnt/data//uuid"] {
            let bad_roots = vec![bad_root.to_owned()];
            assert!(
                validate_compose_subset_with_bind_roots(&compose, &bad_roots).is_err(),
                "非法 root 不应授权：{bad_root}"
            );
        }
    }

    #[test]
    fn strict_subset_still_rejects_every_bind_mount() {
        let compose = bind_compose(&format!("{BIND_ROOT}/docs"), "/data", "ro");
        assert!(validate_compose_subset(&compose).is_err());
        // 即使调用带 roots 的接口，危险字段仍被严格拒绝。
        let roots = vec![BIND_ROOT.to_owned()];
        for bad in [
            "services:\n  app:\n    image: nginx\n    privileged: true\n",
            "services:\n  app:\n    image: nginx\n    network_mode: host\n",
            "services:\n  app:\n    image: nginx\n    pid: host\n",
            "services:\n  app:\n    image: nginx\n    ipc: host\n",
            "services:\n  app:\n    image: nginx\n    cap_add: [NET_ADMIN]\n",
            "services:\n  app:\n    image: nginx\n    devices: [\"/dev/sda:/dev/sda\"]\n",
            "services:\n  app:\n    image: nginx\n    security_opt: [\"seccomp:unconfined\"]\n",
            "services:\n  app:\n    image: nginx\n    build: .\n",
            "services:\n  app:\n    image: nginx\n    env_file: .env\n",
            "services:\n  app:\n    image: nginx\n    user: root\n",
            "services:\n  app:\n    image: nginx\n    container_name: web\n",
            "services:\n  app:\n    image: nginx:${TAG}\n",
        ] {
            assert!(
                validate_compose_subset_with_bind_roots(bad, &roots).is_err(),
                "应拒绝：{bad}"
            );
        }
    }

    #[test]
    fn uninstall_digest_binds_app_and_project() {
        let base = app_uninstall_digest("app", "ovonas-app-123");
        assert_eq!(base.len(), 64);
        assert_ne!(base, app_uninstall_digest("app2", "ovonas-app-123"));
        assert_ne!(base, app_uninstall_digest("app", "ovonas-app-456"));
        assert_eq!(
            base,
            operation_digest(
                OperationKind::AppUninstall,
                "app:app",
                &json!({
                    "action": "uninstall",
                    "app_id": "app",
                    "project": "ovonas-app-123",
                }),
            )
        );
    }
}
