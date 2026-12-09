//! Core ↔ Root Helper 的 RPC 契约（ADR-0009）。
//!
//! 约定：
//! - JSON + serde tagged enum，**固定白名单**，不做动态派发；
//! - envelope 带 `protocol` 版本字段，版本不匹配立即拒绝；
//! - 未知方法不崩溃，返回稳定错误码并写审计；
//! - 密码只出现在 `VerifyPassword` 参数里，Helper 校验后立即零化；
//! - 高危操作必须在 `params` 中携带一次性授权令牌，由 Helper 独立校验。

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{Problem, codes};
use crate::ids::{RequestId, TicketId};
use crate::secret::SecretString;

/// 高危操作类型。授权令牌绑定操作类型，跨类型不可用（§21.1）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    StoragePoolCreate,
    StoragePoolDelete,
    StoragePoolDestroy,
    StoragePoolUnmount,
    DiskWipe,
    FilesystemCheck,
    BtrfsDeviceAdd,
    BtrfsDeviceRemove,
    Mount,
    Unmount,
    AppInstall,
    AppUpdate,
    AppUninstall,
    ConfigRestore,
    FilePurge,
    UserCreate,
    UserDelete,
    GroupCreate,
    GroupDelete,
    RuntimeInstall,
}

impl OperationKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StoragePoolCreate => "storage.pool.create",
            Self::StoragePoolDelete => "storage.pool.delete",
            Self::StoragePoolDestroy => "storage.pool.destroy",
            Self::StoragePoolUnmount => "storage.pool.unmount",
            Self::DiskWipe => "storage.disk.wipe",
            Self::FilesystemCheck => "storage.filesystem.check",
            Self::BtrfsDeviceAdd => "storage.btrfs.device_add",
            Self::BtrfsDeviceRemove => "storage.btrfs.device_remove",
            Self::Mount => "storage.mount",
            Self::Unmount => "storage.unmount",
            Self::AppInstall => "app.install",
            Self::AppUpdate => "app.update",
            Self::AppUninstall => "app.uninstall",
            Self::ConfigRestore => "config.restore",
            Self::FilePurge => "file.purge",
            Self::UserCreate => "user.create",
            Self::UserDelete => "user.delete",
            Self::GroupCreate => "group.create",
            Self::GroupDelete => "group.delete",
            Self::RuntimeInstall => "runtime.install",
        }
    }
}

/// 一次性授权内容。由 Helper 在 PAM 校验通过后生成并签名。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ticket {
    pub op: OperationKind,
    /// 目标稳定标识，例如 `/dev/disk/by-id/ata-...`，禁止使用 `/dev/sdX`。
    pub target: String,
    /// 操作摘要（对规范化后的操作计划做哈希），防止"授权 A 执行 B"。
    pub operation_digest: String,
    pub nonce: TicketId,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl Ticket {
    #[must_use]
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at
    }
}

/// 不透明令牌：`base64url(json).hex(hmac_sha256)`，Core 只负责转发。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TicketToken(String);

impl TicketToken {
    #[must_use]
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// 请求 envelope。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    /// 协议版本，必须等于 [`crate::RPC_PROTOCOL_VERSION`]。
    pub protocol: u16,
    pub id: RequestId,
    #[serde(flatten)]
    pub body: RpcRequest,
}

/// 白名单方法。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum RpcRequest {
    Ping(PingParams),
    GetSystemInfo(GetSystemInfoParams),
    VerifyPassword(VerifyPasswordParams),
    ConsumeTicket(ConsumeTicketParams),
    GetSystemMetrics(GetSystemMetricsParams),
    GetNetworkInfo(GetNetworkInfoParams),
    GetServiceStatus(GetServiceStatusParams),
    CheckDependencies(CheckDependenciesParams),
}

/// 白名单方法名（用于未知方法识别与审计）。
pub const KNOWN_METHODS: &[&str] = &[
    "ping",
    "get_system_info",
    "verify_password",
    "consume_ticket",
    "get_system_metrics",
    "get_network_info",
    "get_service_status",
    "check_dependencies",
];

impl RpcRequest {
    /// 取高危操作携带的票据声明；非高危方法返回 `None`。
    #[must_use]
    pub fn ticket_use(&self) -> Option<TicketUse> {
        match self {
            Self::ConsumeTicket(params) => Some(TicketUse {
                token: params.token.clone(),
                op: params.op,
                target: params.target.clone(),
                operation_digest: params.operation_digest.clone(),
            }),
            _ => None,
        }
    }

    #[must_use]
    pub fn method(&self) -> &'static str {
        match self {
            Self::Ping(_) => "ping",
            Self::GetSystemInfo(_) => "get_system_info",
            Self::VerifyPassword(_) => "verify_password",
            Self::ConsumeTicket(_) => "consume_ticket",
            Self::GetSystemMetrics(_) => "get_system_metrics",
            Self::GetNetworkInfo(_) => "get_network_info",
            Self::GetServiceStatus(_) => "get_service_status",
            Self::CheckDependencies(_) => "check_dependencies",
        }
    }
}

/// 反序列化失败的原因；未知方法不算错误，但必须被记录。
#[derive(Debug)]
pub enum DecodeError {
    Malformed(Problem),
    ProtocolMismatch { expected: u16, actual: u16 },
    UnknownMethod { method: String },
}

impl DecodeError {
    #[must_use]
    pub fn to_problem(&self) -> Problem {
        match self {
            Self::Malformed(problem) => problem.clone(),
            Self::ProtocolMismatch { expected, actual } => Problem::new(
                codes::RPC_PROTOCOL,
                format!("RPC 协议版本不匹配：期望 {expected}，收到 {actual}"),
            ),
            Self::UnknownMethod { method } => Problem::new(
                codes::RPC_UNKNOWN_METHOD,
                format!("未授权的 RPC 方法：{method}"),
            ),
        }
    }
}

impl Request {
    /// 解码请求。
    ///
    /// 先用 `serde_json::Value` 提取 `protocol` / `method`，再做类型化解析，
    /// 这样未知方法不会因为 serde 的"unknown variant"错误而丢失方法名。
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() > crate::rpc::MAX_FRAME_BYTES {
            return Err(DecodeError::Malformed(Problem::new(
                codes::RPC_FRAME_TOO_LARGE,
                "RPC 帧超过 1 MiB 上限",
            )));
        }

        let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|error| {
            DecodeError::Malformed(
                Problem::new(codes::VALIDATION, "RPC 请求不是合法 JSON")
                    .with_detail(error.to_string()),
            )
        })?;

        let protocol = value.get("protocol").and_then(serde_json::Value::as_u64);
        let method = value
            .get("method")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned);

        let (Some(protocol), Some(method)) = (protocol, method) else {
            return Err(DecodeError::Malformed(Problem::new(
                codes::RPC_PROTOCOL,
                "RPC envelope 缺少 protocol 或 method 字段",
            )));
        };

        if protocol != u64::from(crate::RPC_PROTOCOL_VERSION) {
            return Err(DecodeError::ProtocolMismatch {
                expected: crate::RPC_PROTOCOL_VERSION,
                actual: u16::try_from(protocol).unwrap_or(u16::MAX),
            });
        }

        if !KNOWN_METHODS.contains(&method.as_str()) {
            return Err(DecodeError::UnknownMethod { method });
        }

        serde_json::from_value(value).map_err(|error| {
            DecodeError::Malformed(
                Problem::new(codes::VALIDATION, "RPC 参数不合法").with_detail(error.to_string()),
            )
        })
    }

    #[must_use]
    pub fn id(&self) -> RequestId {
        self.id
    }
}

/// 响应 envelope；`result` 区分成功载荷与结构化错误。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response {
    pub protocol: u16,
    pub id: RequestId,
    #[serde(flatten)]
    pub result: RpcResult,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", content = "data", rename_all = "snake_case")]
pub enum RpcResult {
    Pong(Pong),
    SystemInfo(SystemInfo),
    Reauth(TicketGrant),
    TicketAccepted(TicketAccepted),
    SystemMetrics(SystemMetrics),
    NetworkInfo(NetworkInfo),
    ServiceStatus(ServiceStatusList),
    Dependencies(DependencyReport),
    Denied(Problem),
}

impl Response {
    #[must_use]
    pub fn ok(id: RequestId, result: RpcResult) -> Self {
        Self {
            protocol: crate::RPC_PROTOCOL_VERSION,
            id,
            result,
        }
    }

    #[must_use]
    pub fn denied(id: RequestId, problem: Problem) -> Self {
        Self {
            protocol: crate::RPC_PROTOCOL_VERSION,
            id,
            result: RpcResult::Denied(problem),
        }
    }

    /// 取成功载荷，否则把 `Denied` 转成 [`Problem`]。
    pub fn into_result(self) -> Result<RpcResult, Problem> {
        match self.result {
            RpcResult::Denied(problem) => Err(problem),
            other => Ok(other),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PingParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub echo: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pong {
    pub version: String,
    pub uptime_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub echo: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GetSystemInfoParams {}

/// 系统信息。字段全部来自 Linux 原生接口（§13），不引入额外依赖。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SystemInfo {
    pub hostname: String,
    pub os_name: String,
    pub os_version: String,
    pub kernel: String,
    pub arch: String,
    pub cpu_count: u32,
    pub memory_total_kib: u64,
    pub memory_available_kib: u64,
    pub uptime_secs: u64,
    pub load_average: [f64; 3],
    pub ovonas_version: String,
    /// Helper 是否为 root（用于前端提示"特权侧未就绪"）。
    pub helper_privileged: bool,
}

/// 二次认证请求：Core 只转发密码，不保存、不记录。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyPasswordParams {
    /// 宿主机 sudo 用户名。
    pub admin_user: String,
    pub password: SecretString,
    pub op: OperationKind,
    pub target: String,
    pub operation_digest: String,
}

/// 授权结果：Core 仅转发不带密码的令牌。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TicketGrant {
    pub token: TicketToken,
    pub op: OperationKind,
    pub target: String,
    pub expires_at: DateTime<Utc>,
}

/// 消费令牌：高危 RPC 在真正执行前的统一入口。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsumeTicketParams {
    pub token: TicketToken,
    pub op: OperationKind,
    pub target: String,
    pub operation_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TicketAccepted {
    pub ticket: Ticket,
}

// ---------------------------------------------------------------------------
// P1：系统监控 / 网络信息 / 服务状态 / 依赖检查
//
// 这些方法全部只读，不携带票据，也不接受任何路径/命令参数；Helper 侧的
// 程序名与 systemd 单元名都是编译期白名单，避免把 RPC 变成执行面。
// ---------------------------------------------------------------------------

/// `get_system_metrics` 参数。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GetSystemMetricsParams {
    /// CPU 使用率的采样窗口（毫秒）。Helper 会夹到 50..=1000，默认 200。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_millis: Option<u64>,
}

/// CPU 使用率（两次 `/proc/stat` 采样之间的比例）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CpuMetrics {
    pub cores: u32,
    /// 0..=100，保留一位小数。
    pub usage_percent: f64,
    pub user_percent: f64,
    pub system_percent: f64,
    pub iowait_percent: f64,
}

/// 内存使用情况（KiB）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryMetrics {
    pub total_kib: u64,
    pub available_kib: u64,
    pub used_kib: u64,
    pub used_percent: f64,
}

/// Swap 使用情况（KiB）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SwapMetrics {
    pub total_kib: u64,
    pub free_kib: u64,
    pub used_kib: u64,
}

/// 网络接口累计计数（来自 `/proc/net/dev`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkCounters {
    pub interface: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
}

/// 块设备累计计数（来自 `/proc/diskstats`，只保留整盘设备）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskStats {
    pub device: String,
    pub reads_completed: u64,
    pub writes_completed: u64,
    pub read_sectors: u64,
    pub write_sectors: u64,
    pub io_in_progress: u64,
}

/// 一次完整的系统指标快照。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SystemMetrics {
    pub sampled_at: DateTime<Utc>,
    pub uptime_secs: u64,
    pub load_average: [f64; 3],
    pub cpu: CpuMetrics,
    pub memory: MemoryMetrics,
    pub swap: SwapMetrics,
    pub network: Vec<NetworkCounters>,
    pub disks: Vec<DiskStats>,
}

/// `get_network_info` 参数（无）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GetNetworkInfoParams {}

/// 单个接口的地址。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceAddress {
    /// 例如 `192.168.1.10` 或 `fe80::1`。
    pub address: String,
    pub prefix_len: u8,
    /// `ipv4` / `ipv6`。
    pub family: String,
}

/// 网络接口。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInterface {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    pub up: bool,
    pub loopback: bool,
    pub addresses: Vec<InterfaceAddress>,
}

/// 网络配置快照。只读；P1 不做任何修改（§21.4）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInfo {
    pub hostname: String,
    pub interfaces: Vec<NetworkInterface>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_gateway: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_interface: Option<String>,
    pub dns_servers: Vec<String>,
    pub search_domains: Vec<String>,
}

/// `get_service_status` 参数。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GetServiceStatusParams {
    /// 只接受 Helper 白名单内的单元名；未知名字会被忽略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub units: Option<Vec<String>>,
}

/// 单个 systemd 单元状态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub unit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// `loaded` / `not-found` / `masked` 等（systemctl `LoadState`）。
    pub load_state: String,
    /// `active` / `inactive` / `failed` / `unknown`。
    pub active_state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_file_state: Option<String>,
    /// 单元文件是否存在（`LoadState != not-found`）。
    pub present: bool,
}

/// `get_service_status` 结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatusList {
    pub services: Vec<ServiceStatus>,
}

/// `check_dependencies` 参数（无）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CheckDependenciesParams {}

/// 依赖类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyClass {
    /// 缺少会禁用核心功能（例如 ext4 文件系统创建）。
    Required,
    /// 缺少只禁用对应模块（SMB / NFS / SMART / 容器）。
    Optional,
    /// 建议安装，缺失时给出提示。
    Recommended,
    /// 检测到互斥/冲突的组件（例如同时存在 docker 与 podman 运行时）。
    Conflict,
}

impl DependencyClass {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Optional => "optional",
            Self::Recommended => "recommended",
            Self::Conflict => "conflict",
        }
    }
}

/// 一个被探测的依赖项。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyItem {
    /// 能力名，例如 `ext4` / `btrfs` / `smb`。
    pub capability: String,
    /// 探测的程序名（白名单），例如 `mke2fs`。
    pub program: String,
    pub class: DependencyClass,
    pub present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// 发行版信息（来自 `/etc/os-release`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistroInfo {
    pub id: String,
    pub id_like: Vec<String>,
    pub pretty_name: String,
}

/// 依赖检查报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyReport {
    pub distro: DistroInfo,
    pub items: Vec<DependencyItem>,
    /// 缺失的必需能力名。
    pub missing_required: Vec<String>,
    /// 缺失的可选/建议能力名。
    pub missing_optional: Vec<String>,
    /// 需要安装的包名（已按发行版映射）。
    pub install_packages: Vec<String>,
    /// 面向用户的安装提示，例如 `sudo apt install -y e2fsprogs`；Helper 只生成不执行。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_command: Option<String>,
    pub checked_at: DateTime<Utc>,
}

/// 操作摘要的规范化规则（ADR-0002：票据绑定"操作摘要"）。
///
/// 摘要必须由 **Core 与 Helper 用同一套规则**独立计算，否则票据永远对不上：
///
/// ```text
/// sha256_hex( op.as_str() 0x1f target 0x1f canonical_json(plan) )
/// ```
///
/// - `0x1f`（Unit Separator）分隔字段，避免 `a + bc` 与 `ab + c` 冲突；
/// - `canonical_json` 递归按键名排序，数组保持顺序；字符串按 JSON 转义；
/// - 摘要只覆盖**操作语义**（类型、目标、计划），不覆盖请求时间、用户名等易变字段。
#[must_use]
pub fn operation_digest(op: OperationKind, target: &str, plan: &serde_json::Value) -> String {
    use sha2::{Digest as _, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(op.as_str().as_bytes());
    hasher.update([0x1f]);
    hasher.update(target.as_bytes());
    hasher.update([0x1f]);
    hasher.update(canonical_json(plan).as_bytes());
    to_hex(&hasher.finalize())
}

/// 删除用户票据的稳定目标标识（与用户名解耦，避免改名后票据仍然可用）。
#[must_use]
pub fn user_delete_target(user_id: i64) -> String {
    format!("user:{user_id}")
}

/// 删除用户的规范化操作摘要。Core、CLI 与前端必须用同一规则计算。
#[must_use]
pub fn user_delete_digest(user_id: i64, username: &str) -> String {
    operation_digest(
        OperationKind::UserDelete,
        &user_delete_target(user_id),
        &serde_json::json!({ "user_id": user_id, "username": username }),
    )
}

/// 规范化 JSON：对象键排序递归、数组保序、无多余空白。
#[must_use]
pub fn canonical_json(value: &serde_json::Value) -> String {
    use serde_json::Value;

    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(boolean) => boolean.to_string(),
        Value::Number(number) => number.to_string(),
        Value::String(text) => string_literal(text),
        Value::Array(items) => {
            let inner: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", inner.join(","))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            let inner: Vec<String> = keys
                .into_iter()
                .filter_map(|key| {
                    map.get(key)
                        .map(|value| format!("{}:{}", string_literal(key), canonical_json(value)))
                })
                .collect();
            format!("{{{}}}", inner.join(","))
        }
    }
}

fn string_literal(text: &str) -> String {
    // serde_json 对 &str 的序列化不会失败；失败时退化为空字符串，摘要仍然确定。
    serde_json::to_string(text).unwrap_or_else(|_| "\"\"".to_owned())
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

/// 高危操作必须携带的票据使用声明。
///
/// 未来每个高危 RPC 方法都把该结构内嵌在参数里，Helper 侧统一走
/// [`crate::rpc::RpcRequest::ticket_use`] 取出并校验，避免各方法各写一套。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketUse {
    pub token: TicketToken,
    pub op: OperationKind,
    pub target: String,
    pub operation_digest: String,
}

/// 单帧最大 1 MiB（ADR-0009）；大文件走独立通道，不经过 RPC。
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// 便捷构造：`Request::new(RpcRequest::Ping(..))`。
impl Request {
    #[must_use]
    pub fn new(body: RpcRequest) -> Self {
        Self {
            protocol: crate::RPC_PROTOCOL_VERSION,
            id: RequestId::new(),
            body,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_ping() {
        let request = Request::new(RpcRequest::Ping(PingParams {
            echo: Some("hi".into()),
        }));
        let bytes = serde_json::to_vec(&request).expect("serialize");
        let decoded = Request::decode(&bytes).expect("decode");
        assert_eq!(decoded.id(), request.id());
        assert_eq!(decoded.body.method(), "ping");
    }

    #[test]
    fn unknown_method_is_reported_not_panicked() {
        let raw = serde_json::json!({
            "protocol": crate::RPC_PROTOCOL_VERSION,
            "id": uuid::Uuid::new_v4(),
            "method": "exec_shell",
            "params": {"cmd": "rm -rf /"}
        });
        let bytes = serde_json::to_vec(&raw).expect("serialize");
        match Request::decode(&bytes) {
            Err(DecodeError::UnknownMethod { method }) => assert_eq!(method, "exec_shell"),
            other => panic!("应识别为未知方法，实际 {other:?}"),
        }
    }

    #[test]
    fn protocol_mismatch_is_reported() {
        let raw = serde_json::json!({
            "protocol": 99,
            "id": uuid::Uuid::new_v4(),
            "method": "ping",
            "params": {}
        });
        let bytes = serde_json::to_vec(&raw).expect("serialize");
        assert!(matches!(
            Request::decode(&bytes),
            Err(DecodeError::ProtocolMismatch {
                expected: 1,
                actual: 99
            })
        ));
    }

    #[test]
    fn oversized_frame_is_rejected() {
        let bytes = vec![b' '; MAX_FRAME_BYTES + 1];
        assert!(matches!(
            Request::decode(&bytes),
            Err(DecodeError::Malformed(problem)) if problem.code == codes::RPC_FRAME_TOO_LARGE
        ));
    }
}

#[cfg(test)]
mod digest_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_json_sorts_keys_recursively() {
        let left = json!({"b": 1, "a": {"y": [2, 3], "x": "值"}});
        let right = json!({"a": {"x": "值", "y": [2, 3]}, "b": 1});
        assert_eq!(canonical_json(&left), canonical_json(&right));
        assert_eq!(canonical_json(&left), r#"{"a":{"x":"值","y":[2,3]},"b":1}"#);
    }

    #[test]
    fn digest_is_stable_across_key_order() {
        let plan_a =
            json!({"mount": "/srv/data", "fs": "btrfs", "devices": ["by-id/a", "by-id/b"]});
        let plan_b =
            json!({"devices": ["by-id/a", "by-id/b"], "fs": "btrfs", "mount": "/srv/data"});
        let a = operation_digest(
            OperationKind::StoragePoolCreate,
            "/dev/disk/by-id/ata-x",
            &plan_a,
        );
        let b = operation_digest(
            OperationKind::StoragePoolCreate,
            "/dev/disk/by-id/ata-x",
            &plan_b,
        );
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|ch| ch.is_ascii_hexdigit()));
    }

    #[test]
    fn digest_binds_operation_target_and_plan() {
        let plan = json!({"fs": "ext4"});
        let base = operation_digest(OperationKind::DiskWipe, "/dev/disk/by-id/ata-x", &plan);
        let other_target =
            operation_digest(OperationKind::DiskWipe, "/dev/disk/by-id/ata-y", &plan);
        let other_op = operation_digest(
            OperationKind::FilesystemCheck,
            "/dev/disk/by-id/ata-x",
            &plan,
        );
        let other_plan = operation_digest(
            OperationKind::DiskWipe,
            "/dev/disk/by-id/ata-x",
            &json!({"fs": "btrfs"}),
        );
        assert_ne!(base, other_target);
        assert_ne!(base, other_op);
        assert_ne!(base, other_plan);
    }

    #[test]
    fn separators_prevent_field_concatenation_collisions() {
        let plan = json!({});
        let a = operation_digest(OperationKind::Mount, "ab", &plan);
        let b = operation_digest(OperationKind::Mount, "a", &json!({"b": true}));
        assert_ne!(a, b);
    }

    #[test]
    fn ticket_use_is_exposed_for_high_risk_methods() {
        let request = Request::new(RpcRequest::ConsumeTicket(ConsumeTicketParams {
            token: TicketToken::new("t"),
            op: OperationKind::Mount,
            target: "/dev/disk/by-id/ata-x".to_owned(),
            operation_digest: "d".to_owned(),
        }));
        let usage = request.body.ticket_use().expect("consume_ticket 属于高危");
        assert_eq!(usage.op, OperationKind::Mount);

        let ping = Request::new(RpcRequest::Ping(PingParams::default()));
        assert!(ping.body.ticket_use().is_none());
    }
}

#[cfg(test)]
mod p1_tests {
    use super::*;

    fn metrics() -> SystemMetrics {
        SystemMetrics {
            sampled_at: DateTime::from_timestamp(0, 0).expect("合法时间戳"),
            uptime_secs: 42,
            load_average: [0.1, 0.2, 0.3],
            cpu: CpuMetrics {
                cores: 4,
                usage_percent: 12.5,
                user_percent: 8.0,
                system_percent: 4.5,
                iowait_percent: 0.0,
            },
            memory: MemoryMetrics {
                total_kib: 8_192_000,
                available_kib: 4_096_000,
                used_kib: 4_096_000,
                used_percent: 50.0,
            },
            swap: SwapMetrics {
                total_kib: 1_048_576,
                free_kib: 1_048_576,
                used_kib: 0,
            },
            network: vec![NetworkCounters {
                interface: "eth0".to_owned(),
                rx_bytes: 1,
                tx_bytes: 2,
                rx_packets: 3,
                tx_packets: 4,
                rx_errors: 0,
                tx_errors: 0,
            }],
            disks: vec![DiskStats {
                device: "sda".to_owned(),
                reads_completed: 1,
                writes_completed: 2,
                read_sectors: 3,
                write_sectors: 4,
                io_in_progress: 0,
            }],
        }
    }

    #[test]
    fn round_trip_get_system_metrics() {
        let request = Request::new(RpcRequest::GetSystemMetrics(GetSystemMetricsParams {
            sample_millis: Some(200),
        }));
        let bytes = serde_json::to_vec(&request).expect("serialize");
        let decoded = Request::decode(&bytes).expect("decode");
        assert_eq!(decoded.body.method(), "get_system_metrics");
        match decoded.body {
            RpcRequest::GetSystemMetrics(params) => {
                assert_eq!(params.sample_millis, Some(200));
            }
            other => panic!("期望 GetSystemMetrics，实际 {other:?}"),
        }

        let response = Response::ok(request.id(), RpcResult::SystemMetrics(metrics()));
        let round_trip: Response =
            serde_json::from_slice(&serde_json::to_vec(&response).expect("serialize"))
                .expect("decode");
        match round_trip.result {
            RpcResult::SystemMetrics(value) => assert_eq!(value, metrics()),
            other => panic!("期望 SystemMetrics，实际 {other:?}"),
        }
    }

    #[test]
    fn round_trip_network_info() {
        let info = NetworkInfo {
            hostname: "nas".to_owned(),
            interfaces: vec![NetworkInterface {
                name: "eth0".to_owned(),
                mac: Some("aa:bb:cc:dd:ee:ff".to_owned()),
                up: true,
                loopback: false,
                addresses: vec![InterfaceAddress {
                    address: "192.168.1.10".to_owned(),
                    prefix_len: 24,
                    family: "ipv4".to_owned(),
                }],
            }],
            default_gateway: Some("192.168.1.1".to_owned()),
            gateway_interface: Some("eth0".to_owned()),
            dns_servers: vec!["1.1.1.1".to_owned()],
            search_domains: vec!["lan".to_owned()],
        };

        let request = Request::new(RpcRequest::GetNetworkInfo(GetNetworkInfoParams {}));
        let decoded =
            Request::decode(&serde_json::to_vec(&request).expect("serialize")).expect("decode");
        assert_eq!(decoded.body.method(), "get_network_info");

        let response = Response::ok(request.id(), RpcResult::NetworkInfo(info.clone()));
        let round_trip: Response =
            serde_json::from_slice(&serde_json::to_vec(&response).expect("serialize"))
                .expect("decode");
        match round_trip.result {
            RpcResult::NetworkInfo(value) => assert_eq!(value, info),
            other => panic!("期望 NetworkInfo，实际 {other:?}"),
        }
    }

    #[test]
    fn round_trip_service_status() {
        let request = Request::new(RpcRequest::GetServiceStatus(GetServiceStatusParams {
            units: Some(vec!["smbd".to_owned()]),
        }));
        let decoded =
            Request::decode(&serde_json::to_vec(&request).expect("serialize")).expect("decode");
        assert_eq!(decoded.body.method(), "get_service_status");

        let list = ServiceStatusList {
            services: vec![ServiceStatus {
                unit: "smbd".to_owned(),
                description: Some("Samba SMB Daemon".to_owned()),
                load_state: "loaded".to_owned(),
                active_state: "active".to_owned(),
                sub_state: Some("running".to_owned()),
                unit_file_state: Some("enabled".to_owned()),
                present: true,
            }],
        };
        let response = Response::ok(request.id(), RpcResult::ServiceStatus(list.clone()));
        let round_trip: Response =
            serde_json::from_slice(&serde_json::to_vec(&response).expect("serialize"))
                .expect("decode");
        match round_trip.result {
            RpcResult::ServiceStatus(value) => assert_eq!(value, list),
            other => panic!("期望 ServiceStatus，实际 {other:?}"),
        }
    }

    #[test]
    fn round_trip_dependencies() {
        let request = Request::new(RpcRequest::CheckDependencies(CheckDependenciesParams {}));
        let decoded =
            Request::decode(&serde_json::to_vec(&request).expect("serialize")).expect("decode");
        assert_eq!(decoded.body.method(), "check_dependencies");

        let report = DependencyReport {
            distro: DistroInfo {
                id: "debian".to_owned(),
                id_like: vec![],
                pretty_name: "Debian GNU/Linux 13".to_owned(),
            },
            items: vec![DependencyItem {
                capability: "ext4".to_owned(),
                program: "mke2fs".to_owned(),
                class: DependencyClass::Required,
                present: false,
                version: None,
                path: None,
                note: Some("缺少后无法创建 ext4 存储池".to_owned()),
            }],
            missing_required: vec!["ext4".to_owned()],
            missing_optional: vec![],
            install_packages: vec!["e2fsprogs".to_owned()],
            install_command: Some("sudo apt install -y e2fsprogs".to_owned()),
            checked_at: DateTime::from_timestamp(0, 0).expect("合法时间戳"),
        };
        let response = Response::ok(request.id(), RpcResult::Dependencies(report.clone()));
        let round_trip: Response =
            serde_json::from_slice(&serde_json::to_vec(&response).expect("serialize"))
                .expect("decode");
        match round_trip.result {
            RpcResult::Dependencies(value) => assert_eq!(value, report),
            other => panic!("期望 Dependencies，实际 {other:?}"),
        }
    }

    #[test]
    fn known_methods_match_method_names() {
        let requests = vec![
            Request::new(RpcRequest::Ping(PingParams::default())),
            Request::new(RpcRequest::GetSystemInfo(GetSystemInfoParams {})),
            Request::new(RpcRequest::GetSystemMetrics(
                GetSystemMetricsParams::default(),
            )),
            Request::new(RpcRequest::GetNetworkInfo(GetNetworkInfoParams {})),
            Request::new(RpcRequest::GetServiceStatus(
                GetServiceStatusParams::default(),
            )),
            Request::new(RpcRequest::CheckDependencies(CheckDependenciesParams {})),
        ];
        for request in requests {
            assert!(
                KNOWN_METHODS.contains(&request.body.method()),
                "{} 必须出现在 KNOWN_METHODS",
                request.body.method()
            );
        }
        assert_eq!(KNOWN_METHODS.len(), 8);
    }

    #[test]
    fn user_delete_digest_binds_id_and_username() {
        let base = user_delete_digest(7, "alice");
        assert_eq!(user_delete_target(7), "user:7");
        assert_eq!(base.len(), 64);
        assert_ne!(base, user_delete_digest(8, "alice"));
        assert_ne!(base, user_delete_digest(7, "bob"));
        assert_eq!(
            base,
            operation_digest(
                OperationKind::UserDelete,
                "user:7",
                &serde_json::json!({ "username": "alice", "user_id": 7 })
            )
        );
    }
}
