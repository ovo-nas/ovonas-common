//! 任务模型与状态机（ADR-0004）。
//!
//! 状态机：`queued → running → succeeded | failed | cancelled | interrupted`。
//! Core 重启后把残留的 `running` 标记为 `interrupted`，**不自动重试任何危险操作**。

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::Problem;
use crate::ids::{AuditId, TaskId, UserId};

/// 任务状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
    Interrupted,
}

impl TaskStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Interrupted => "interrupted",
        }
    }

    #[must_use]
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Cancelled | Self::Interrupted
        )
    }

    /// 合法迁移；非法迁移必须被拒绝并记审计。
    #[must_use]
    pub fn can_transition_to(self, next: Self) -> bool {
        match self {
            Self::Queued => matches!(next, Self::Running | Self::Cancelled),
            Self::Running => matches!(
                next,
                Self::Succeeded | Self::Failed | Self::Cancelled | Self::Interrupted
            ),
            Self::Succeeded | Self::Failed | Self::Cancelled | Self::Interrupted => false,
        }
    }
}

impl std::str::FromStr for TaskStatus {
    type Err = crate::error::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "queued" => Ok(Self::Queued),
            "running" => Ok(Self::Running),
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            "cancelled" => Ok(Self::Cancelled),
            "interrupted" => Ok(Self::Interrupted),
            other => Err(crate::error::Error::Config(format!(
                "未知任务状态：{other}"
            ))),
        }
    }
}

/// 进度上报。`percent` 允许未知（长期任务只有阶段信息时用 `message`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TaskProgress {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percent: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
}

impl TaskProgress {
    #[must_use]
    pub fn percent(value: u8) -> Self {
        Self {
            percent: Some(value.min(100)),
            ..Self::default()
        }
    }
}

/// 持久化任务。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Task {
    pub id: TaskId,
    /// 任务类型，例如 `storage.pool.create`（与 [`crate::rpc::OperationKind`] 对齐）。
    pub kind: String,
    pub status: TaskStatus,
    /// 互斥目标：同一目标的存储操作排队执行（ADR-0004）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub payload: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<TaskProgress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Problem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<UserId>,
    /// 危险任务必须绑定审计事件（§2.1）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_id: Option<AuditId>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Task {
    #[must_use]
    pub fn new(kind: impl Into<String>, payload: Value) -> Self {
        let now = Utc::now();
        Self {
            id: TaskId::new(),
            kind: kind.into(),
            status: TaskStatus::Queued,
            target: None,
            payload,
            progress: None,
            result: None,
            error: None,
            owner: None,
            audit_id: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[must_use]
    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }

    #[must_use]
    pub fn with_owner(mut self, owner: UserId) -> Self {
        self.owner = Some(owner);
        self
    }

    /// 状态迁移；返回新状态，非法迁移返回 `false`。
    pub fn transition(&mut self, next: TaskStatus) -> bool {
        if !self.status.can_transition_to(next) {
            return false;
        }
        self.status = next;
        self.updated_at = Utc::now();
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_states_are_final() {
        for status in [
            TaskStatus::Succeeded,
            TaskStatus::Failed,
            TaskStatus::Cancelled,
            TaskStatus::Interrupted,
        ] {
            assert!(status.is_terminal());
            assert!(!status.can_transition_to(TaskStatus::Running));
        }
    }

    #[test]
    fn running_can_be_interrupted_after_restart() {
        assert!(TaskStatus::Running.can_transition_to(TaskStatus::Interrupted));
        assert!(TaskStatus::Queued.can_transition_to(TaskStatus::Running));
        assert!(!TaskStatus::Queued.can_transition_to(TaskStatus::Succeeded));
    }

    #[test]
    fn illegal_transition_is_rejected() {
        let mut task = Task::new("storage.pool.create", serde_json::json!({}));
        assert!(!task.transition(TaskStatus::Succeeded));
        assert_eq!(task.status, TaskStatus::Queued);
        assert!(task.transition(TaskStatus::Running));
    }
}
