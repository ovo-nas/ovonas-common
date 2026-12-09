//! 审计事件模型（ADR-0004 / §2.1）。
//!
//! Core 与 Helper 双写，使用同一个 `AuditId` 关联；审计日志不随任务结果丢失。
//! 审计事件是**只追加**的：不提供更新与删除路径。

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ids::AuditId;

/// 事件产生方。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditSource {
    Core,
    Helper,
}

impl AuditSource {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Helper => "helper",
        }
    }
}

/// 行为主体。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    /// `system` / `administrator` / `user` / `unknown`。
    pub kind: String,
    /// ovoNAS 用户名或宿主机用户名；系统行为为 `system`。
    pub name: String,
    /// 关联的宿主机 UID（若已知）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
}

impl Actor {
    #[must_use]
    pub fn system() -> Self {
        Self {
            kind: "system".to_owned(),
            name: "system".to_owned(),
            uid: None,
        }
    }

    #[must_use]
    pub fn administrator(name: impl Into<String>, uid: Option<u32>) -> Self {
        Self {
            kind: "administrator".to_owned(),
            name: name.into(),
            uid,
        }
    }

    #[must_use]
    pub fn user(name: impl Into<String>, uid: Option<u32>) -> Self {
        Self {
            kind: "user".to_owned(),
            name: name.into(),
            uid,
        }
    }
}

/// 结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Success,
    Failure,
    Denied,
}

impl AuditOutcome {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Denied => "denied",
        }
    }
}

/// 审计事件。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: AuditId,
    pub at: DateTime<Utc>,
    pub source: AuditSource,
    pub actor: Actor,
    /// 动作名，与 `OperationKind::as_str()` 或 `auth.login` 之类的稳定字符串一致。
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub outcome: AuditOutcome,
    /// 关联的 RPC 请求 / HTTP 请求标识。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// 附加细节；**禁止**写入密码、令牌明文、文件内容。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<Value>,
}

impl AuditEvent {
    #[must_use]
    pub fn new(source: AuditSource, actor: Actor, action: impl Into<String>) -> Self {
        Self {
            id: AuditId::new(),
            at: Utc::now(),
            source,
            actor,
            action: action.into(),
            target: None,
            outcome: AuditOutcome::Success,
            request_id: None,
            detail: None,
        }
    }

    #[must_use]
    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }

    #[must_use]
    pub fn with_outcome(mut self, outcome: AuditOutcome) -> Self {
        self.outcome = outcome;
        self
    }

    #[must_use]
    pub fn with_request_id(mut self, request_id: impl Into<String>) -> Self {
        self.request_id = Some(request_id.into());
        self
    }

    #[must_use]
    pub fn with_detail(mut self, detail: Value) -> Self {
        self.detail = Some(detail);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_serializes_with_stable_fields() {
        let event = AuditEvent::new(
            AuditSource::Core,
            Actor::administrator("alice", Some(1000)),
            "storage.pool.create",
        )
        .with_target("/dev/disk/by-id/ata-EXAMPLE")
        .with_outcome(AuditOutcome::Denied);

        let json = serde_json::to_value(&event).expect("serialize");
        assert_eq!(json["source"], "core");
        assert_eq!(json["outcome"], "denied");
        assert_eq!(json["actor"]["kind"], "administrator");
    }
}
