//! 错误模型。
//!
//! 对外统一序列化为 `application/problem+json`，并携带**稳定机器码**（§16 / ADR-0007）。
//! 机器码一旦发布不得修改含义，只能新增。

use serde::{Deserialize, Serialize};

/// 稳定错误码。新增只追加，不复用、不改语义。
pub mod codes {
    // 通用
    pub const INTERNAL: &str = "internal.error";
    pub const NOT_FOUND: &str = "resource.not_found";
    pub const CONFLICT: &str = "resource.conflict";
    pub const VALIDATION: &str = "request.validation_failed";
    pub const UNAVAILABLE: &str = "service.unavailable";
    pub const TIMEOUT: &str = "service.timeout";

    // 认证与授权
    pub const UNAUTHENTICATED: &str = "auth.unauthenticated";
    pub const FORBIDDEN: &str = "auth.forbidden";
    pub const REAUTH_REQUIRED: &str = "auth.reauth_required";
    pub const REAUTH_FAILED: &str = "auth.reauth_failed";
    pub const SETUP_TOKEN_INVALID: &str = "auth.setup_token_invalid";
    pub const LOCKED: &str = "auth.account_locked";
    pub const CSRF: &str = "auth.csrf_invalid";

    // RPC
    pub const RPC_PROTOCOL: &str = "rpc.protocol_mismatch";
    pub const RPC_FRAME_TOO_LARGE: &str = "rpc.frame_too_large";
    pub const RPC_UNKNOWN_METHOD: &str = "rpc.unknown_method";
    pub const RPC_PEER_REJECTED: &str = "rpc.peer_rejected";
    pub const RPC_TICKET_INVALID: &str = "rpc.ticket_invalid";
    pub const RPC_TICKET_EXPIRED: &str = "rpc.ticket_expired";
    pub const RPC_TICKET_CONSUMED: &str = "rpc.ticket_consumed";
    pub const RPC_TARGET_MISMATCH: &str = "rpc.ticket_target_mismatch";

    // 存储
    pub const STORAGE_DEVICE_BUSY: &str = "storage.device_busy";
    pub const STORAGE_DEVICE_PROTECTED: &str = "storage.device_protected";
    pub const STORAGE_DEVICE_UNKNOWN: &str = "storage.device_unknown";
    // 存储（P2 追加；只追加，不复用旧码）
    pub const STORAGE_POOL_NOT_FOUND: &str = "storage.pool_not_found";
    /// 计划被阻塞（系统盘、设备忙、RAID 副本不足等，`blockers` 里有明细）。
    pub const STORAGE_PLAN_BLOCKED: &str = "storage.plan_blocked";
    /// 计划里的命令不在 Helper 白名单内（或参数不合规），Helper 拒绝执行。
    pub const STORAGE_COMMAND_REJECTED: &str = "storage.command_rejected";
    /// 已通过白名单的命令执行失败（退出码非 0）。
    pub const STORAGE_COMMAND_FAILED: &str = "storage.command_failed";
    /// 严格模式下挂载点不在 `storage.pool_root` 之下。
    pub const STORAGE_MOUNT_OUTSIDE_ROOT: &str = "storage.mount_outside_root";
    /// 第一阶段未提供安全实现的操作（例如完全清零需要 `dd`，白名单暂不含）。
    pub const STORAGE_UNSUPPORTED: &str = "storage.operation_unsupported";

    // 任务
    pub const TASK_NOT_FOUND: &str = "task.not_found";
    pub const TASK_INTERRUPTED: &str = "task.interrupted";

    // 用户与组（P1）
    pub const USER_NOT_FOUND: &str = "user.not_found";
    pub const USERNAME_TAKEN: &str = "user.username_taken";
    pub const USER_DISABLED: &str = "user.disabled";
    pub const USER_LAST_ADMIN: &str = "user.last_administrator";
    pub const USER_SUPER_ADMIN_PROTECTED: &str = "user.super_admin_protected";
    pub const GROUP_NOT_FOUND: &str = "group.not_found";
    pub const GROUP_NAME_TAKEN: &str = "group.name_taken";
    pub const GROUP_MEMBER_EXISTS: &str = "group.member_exists";
    pub const GROUP_MEMBER_NOT_FOUND: &str = "group.member_not_found";

    // 设置（P1）
    pub const SETTINGS_UNSUPPORTED_KEY: &str = "settings.unsupported_key";

    // ---- 网络配置（commit-confirm）----
    pub const NETWORK_PENDING: &str = "network.pending_change";
    pub const NETWORK_CHANGE_NOT_FOUND: &str = "network.change_not_found";
    pub const NETWORK_COMMAND_FAILED: &str = "network.command_failed";

    // ---- P3 文件（ADR-0003 / ADR-0011）----
    /// 路径越界、包含 `..`、绝对路径或非法组件。
    pub const FILE_PATH_INVALID: &str = "file.path_invalid";
    /// 目标不存在。
    pub const FILE_NOT_FOUND: &str = "file.not_found";
    /// 当前 ovoNAS 用户未映射宿主机 UID/GID。
    pub const FILE_IDENTITY_UNMAPPED: &str = "file.identity_unmapped";
    /// 目标已存在且未允许覆盖。
    pub const FILE_CONFLICT: &str = "file.conflict";
    /// 底层 I/O 失败。
    pub const FILE_IO_ERROR: &str = "file.io_error";

    // ---- P4 运行时 ----
    /// 当前版本不支持自动安装/卸载容器运行时。
    pub const RUNTIME_UNSUPPORTED: &str = "runtime.install_unsupported";
    /// 当前版本尚未启用应用部署（Compose 执行器待补）。
    pub const APP_INSTALL_UNSUPPORTED: &str = "app.install_unsupported";
    /// Compose 文件不在应用商店安全子集内。
    pub const APP_COMPOSE_REJECTED: &str = "app.compose_rejected";
    /// 应用已经安装。
    pub const APP_ALREADY_INSTALLED: &str = "app.already_installed";
    /// 应用尚未安装。
    pub const APP_NOT_INSTALLED: &str = "app.not_installed";
    /// 未检测到 Podman 可执行文件。
    pub const RUNTIME_NOT_INSTALLED: &str = "runtime.not_installed";
    /// Podman 命令失败或用户态环境不可用。
    pub const RUNTIME_UNAVAILABLE: &str = "runtime.unavailable";
    /// Podman 命令执行失败（退出码非 0）。
    pub const RUNTIME_COMMAND_FAILED: &str = "runtime.command_failed";
    /// 目标容器不存在或不属于当前用户的用户态命名空间。
    pub const RUNTIME_CONTAINER_NOT_FOUND: &str = "runtime.container_not_found";
    /// 目标镜像不存在或不属于当前用户的用户态命名空间。
    pub const RUNTIME_IMAGE_NOT_FOUND: &str = "runtime.image_not_found";
    /// 目标容器不是 ovoNAS 管理的容器，拒绝执行变更操作。
    pub const RUNTIME_CONTAINER_UNMANAGED: &str = "runtime.container_unmanaged";
    /// 用户态根目录/从属 UID(GID) 准备失败。
    pub const RUNTIME_ROOTLESS_SETUP: &str = "runtime.rootless_setup";
    /// 当前用户的容器管理服务已停用。
    pub const RUNTIME_DISABLED: &str = "runtime.service_disabled";
    /// 镜像仓库/加速源网络不可达。
    pub const RUNTIME_REGISTRY_UNAVAILABLE: &str = "runtime.registry_unavailable";
    /// Compose 项目不存在。
    pub const RUNTIME_COMPOSE_NOT_FOUND: &str = "runtime.compose_not_found";
    /// Podman 网络不存在。
    pub const RUNTIME_NETWORK_NOT_FOUND: &str = "runtime.network_not_found";
}

/// 面向客户端的结构化错误。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    /// 稳定机器码，例如 `storage.device_busy`。
    pub code: String,
    /// 面向人的简短说明（可本地化，机器码不随之变化）。
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// 关联审计 / 请求标识，便于用户在审计日志中定位。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)?;
        if let Some(detail) = &self.detail {
            write!(f, "：{detail}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Problem {}

impl Problem {
    #[must_use]
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            detail: None,
            trace_id: None,
        }
    }

    #[must_use]
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    #[must_use]
    pub fn with_trace(mut self, trace_id: impl Into<String>) -> Self {
        self.trace_id = Some(trace_id.into());
        self
    }
}

/// 内部错误类型；所有对外暴露的路径都必须先转换成 [`Problem`]。
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("{problem}")]
    Problem {
        #[from]
        problem: Problem,
    },
}

impl Error {
    #[must_use]
    pub fn problem(&self) -> Problem {
        match self {
            Self::Problem { problem } => problem.clone(),
            Self::Config(message) => Problem::new(codes::INTERNAL, message.clone()),
            Self::Io(error) => {
                Problem::new(codes::INTERNAL, "I/O 失败").with_detail(error.to_string())
            }
            Self::Serialization(error) => {
                Problem::new(codes::INTERNAL, "序列化失败").with_detail(error.to_string())
            }
        }
    }
}

impl From<std::io::Error> for Problem {
    fn from(value: std::io::Error) -> Self {
        Self::new(codes::INTERNAL, "I/O 失败").with_detail(value.to_string())
    }
}

/// 便捷宏：`problem!(codes::FOO, "message")`。
#[macro_export]
macro_rules! problem {
    ($code:expr, $message:expr) => {
        $crate::error::Problem::new($code, $message)
    };
    ($code:expr, $message:expr, $detail:expr) => {
        $crate::error::Problem::new($code, $message).with_detail($detail)
    };
}
