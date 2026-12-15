//! 设置写回的白名单校验与 TOML 补丁逻辑（Core 与 Helper 共用）。
//!
//! Core 与 Helper 都必须执行同一套规则：Core 负责 API 语义，Helper 负责以
//! root 身份落盘；共享实现避免两边校验漂移。

use serde_json::Value;

use crate::config::Config;
use crate::error::{Problem, codes};

/// 允许 PATCH 的顶层键。
pub const WRITABLE_KEYS: &[&str] = &["hostname", "session_idle_minutes", "storage"];

/// 校验并应用补丁后的结果。
#[derive(Debug)]
pub struct Applied {
    pub config: Config,
    pub text: String,
}

/// 只校验补丁，不读文件；返回是否有实际修改以及修改后的配置。
///
/// 这里返回的新 [`Config`] 已通过 `Config::from_toml` 同等强度校验：
/// 先基于 `current` 修改 TOML 文档，再反序列化校验。
pub fn apply_patch(
    current: &Config,
    existing_toml: &str,
    patch: &Value,
) -> Result<Option<Applied>, Problem> {
    let object = patch
        .as_object()
        .ok_or_else(|| Problem::new(codes::VALIDATION, "请求体必须是 JSON 对象"))?;

    for key in object.keys() {
        if !WRITABLE_KEYS.contains(&key.as_str()) {
            return Err(unsupported(key));
        }
    }

    let hostname = match object.get("hostname") {
        Some(value) => {
            let hostname = value
                .as_str()
                .ok_or_else(|| Problem::new(codes::VALIDATION, "hostname 必须是字符串"))?
                .trim()
                .to_owned();
            validate_hostname(&hostname)?;
            Some(hostname)
        }
        None => None,
    };

    let idle_minutes = match object.get("session_idle_minutes") {
        Some(value) => {
            let minutes = value.as_i64().ok_or_else(|| {
                Problem::new(codes::VALIDATION, "session_idle_minutes 必须是整数")
            })?;
            if !(1..=1_440).contains(&minutes) {
                return Err(
                    Problem::new(codes::VALIDATION, "session_idle_minutes 超出范围")
                        .with_detail("允许 1..=1440 分钟"),
                );
            }
            if minutes > current.auth.session_absolute_hours.saturating_mul(60) {
                return Err(Problem::new(codes::VALIDATION, "闲置过期不能晚于绝对过期")
                    .with_detail(format!(
                        "session_absolute_hours={} → 最多 {} 分钟",
                        current.auth.session_absolute_hours,
                        current.auth.session_absolute_hours.saturating_mul(60)
                    )));
            }
            Some(minutes)
        }
        None => None,
    };

    let strict_pool_root = match object.get("storage") {
        Some(value) => {
            let storage = value
                .as_object()
                .ok_or_else(|| Problem::new(codes::VALIDATION, "storage 必须是对象"))?;
            for key in storage.keys() {
                if key != "strict_pool_root" {
                    return Err(unsupported(&format!("storage.{key}")));
                }
            }
            match storage.get("strict_pool_root") {
                Some(value) => Some(value.as_bool().ok_or_else(|| {
                    Problem::new(codes::VALIDATION, "storage.strict_pool_root 必须是布尔值")
                })?),
                None => None,
            }
        }
        None => None,
    };

    if hostname.is_none() && idle_minutes.is_none() && strict_pool_root.is_none() {
        return Ok(None);
    }

    let mut document: toml::Value = existing_toml
        .parse()
        .map_err(|error| Problem::new(codes::INTERNAL, format!("配置不是合法 TOML：{error}")))?;

    if let Some(hostname) = &hostname {
        table_mut(&mut document, "server")?
            .insert("hostname".to_owned(), toml::Value::String(hostname.clone()));
    }
    if let Some(minutes) = idle_minutes {
        table_mut(&mut document, "auth")?.insert(
            "session_idle_minutes".to_owned(),
            toml::Value::Integer(minutes),
        );
    }
    if let Some(strict) = strict_pool_root {
        table_mut(&mut document, "storage")?
            .insert("strict_pool_root".to_owned(), toml::Value::Boolean(strict));
    }

    let new_text = toml::to_string(&document)
        .map_err(|error| Problem::new(codes::INTERNAL, format!("配置序列化失败：{error}")))?;
    let config = Config::from_toml(&new_text).map_err(|error| {
        Problem::new(codes::VALIDATION, "修改后的配置未通过校验").with_detail(error.to_string())
    })?;
    Ok(Some(Applied {
        config,
        text: new_text,
    }))
}

fn unsupported(key: &str) -> Problem {
    Problem::new(codes::SETTINGS_UNSUPPORTED_KEY, "不支持的设置项").with_detail(format!(
        "未知设置项：{key}；允许的键：{}",
        WRITABLE_KEYS.join(", ")
    ))
}

fn table_mut<'a>(
    document: &'a mut toml::Value,
    key: &str,
) -> Result<&'a mut toml::value::Table, Problem> {
    let root = document
        .as_table_mut()
        .ok_or_else(|| Problem::new(codes::INTERNAL, "配置根节点不是表"))?;
    let entry = root
        .entry(key.to_owned())
        .or_insert_with(|| toml::Value::Table(toml::value::Table::new()));
    entry
        .as_table_mut()
        .ok_or_else(|| Problem::new(codes::INTERNAL, format!("配置项 {key} 不是表")))
}

/// 主机名：RFC 1123 风格，允许点分标签。
pub fn validate_hostname(hostname: &str) -> Result<(), Problem> {
    let invalid = |detail: &str| {
        Problem::new(codes::VALIDATION, "hostname 不合法").with_detail(detail.to_owned())
    };

    if hostname.is_empty() || hostname.len() > 253 {
        return Err(invalid("长度必须在 1..=253 之间"));
    }
    if hostname.starts_with('.') || hostname.ends_with('.') {
        return Err(invalid("不能以点开头或结尾"));
    }
    for label in hostname.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(invalid("每个标签长度为 1..=63"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(invalid("标签不能以连字符开头或结尾"));
        }
        if !label
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
        {
            return Err(invalid("只允许字母、数字、连字符和点"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostname_rules() {
        for ok in ["ovonas.local", "nas", "a-b.example.com"] {
            assert!(validate_hostname(ok).is_ok(), "{ok}");
        }
        for bad in ["", ".ovonas", "ovonas.", "a..b", "-nas", "nas-", "na s"] {
            assert!(validate_hostname(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn rejects_unknown_keys() {
        let error = apply_patch(
            &Config::default(),
            "[server]\nhostname = \"nas\"\n",
            &serde_json::json!({"database": {"path": "/tmp/x"}}),
        )
        .expect_err("database 不可写");
        assert_eq!(error.code, codes::SETTINGS_UNSUPPORTED_KEY);
    }

    #[test]
    fn rewrites_whitelisted_values() {
        let applied = apply_patch(
            &Config::default(),
            "[server]\nhostname = \"old\"\n[auth]\nsession_idle_minutes = 30\n",
            &serde_json::json!({"hostname": "new.local", "storage": {"strict_pool_root": true}}),
        )
        .expect("patch")
        .expect("changed");
        assert_eq!(applied.config.server.hostname, "new.local");
        assert!(applied.config.storage.strict_pool_root);
        assert!(applied.text.contains("new.local"));
    }
}
