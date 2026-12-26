//! 角色与权限矩阵（ADR-0005）。
//!
//! v1 只落最低限度的矩阵（§3.3）；API 层用 [`allows`] 做统一判断，
//! 不允许在各 handler 内散落 `if role == ...` 判断。

use serde::{Deserialize, Serialize};

/// 角色。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Administrator,
    Operator,
    User,
    ReadOnly,
}

impl Role {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Administrator => "administrator",
            Self::Operator => "operator",
            Self::User => "user",
            Self::ReadOnly => "readonly",
        }
    }
}

impl std::str::FromStr for Role {
    type Err = crate::error::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "administrator" => Ok(Self::Administrator),
            "operator" => Ok(Self::Operator),
            "user" => Ok(Self::User),
            "readonly" => Ok(Self::ReadOnly),
            other => Err(crate::error::Error::Config(format!("未知角色：{other}"))),
        }
    }
}

/// 权限。粒度按"资源.动作"，与错误码、审计动作名保持一致。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Permission {
    /// 查看系统状态与监控。
    SystemView,
    /// 用户与共享管理。
    UserManage,
    /// 存储池只读查看。
    StorageView,
    /// 存储池创建 / 删除 / 清空 / 销毁（需要重新认证）。
    StorageDestructive,
    /// 挂载 / 卸载 / Btrfs device add-remove。
    MountControl,
    /// 共享服务配置（SMB / NFS / WebDAV）。
    ShareConfig,
    /// 应用安装 / 更新 / 卸载。
    AppManage,
    /// 查看原始配置。
    ConfigView,
    /// 编辑原始配置。
    ConfigEdit,
    /// 修改宿主机网络配置（地址/网关/DNS/性能模式，二次认证 + commit-confirm）。
    NetworkManage,
    /// 查看审计日志。
    AuditView,
    /// 浏览 / 下载自己可访问的文件。
    FileRead,
    /// 上传 / 新建 / 删除文件（删除还需要一次性票据）。
    FileWrite,
}

/// 权限判定结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// 完全允许。
    Allow,
    /// 仅限自身作用域（例如 Operator 只能管理自己创建的用户/共享）。
    Scoped,
    /// 拒绝。
    Deny,
}

impl Scope {
    #[must_use]
    pub fn is_allowed(self) -> bool {
        matches!(self, Self::Allow | Self::Scoped)
    }
}

/// 权限矩阵。
#[must_use]
pub fn allows(role: Role, permission: Permission) -> Scope {
    use Permission as P;
    use Role as R;
    use Scope::{Allow, Deny, Scoped};

    match permission {
        P::SystemView | P::StorageView => Allow,

        P::UserManage => match role {
            R::Administrator => Allow,
            R::Operator => Scoped,
            R::User | R::ReadOnly => Deny,
        },

        P::StorageDestructive => match role {
            R::Administrator => Allow,
            _ => Deny,
        },

        P::MountControl | P::ShareConfig | P::AppManage => match role {
            R::Administrator | R::Operator => Allow,
            R::User | R::ReadOnly => Deny,
        },

        P::ConfigView => match role {
            R::Administrator | R::Operator => Allow,
            R::User | R::ReadOnly => Deny,
        },

        // ADR-0005：Operator 只能**查看**原始配置，编辑仅限 Administrator。
        P::ConfigEdit | P::NetworkManage => match role {
            R::Administrator => Allow,
            R::Operator | R::User | R::ReadOnly => Deny,
        },

        P::AuditView => match role {
            R::Administrator | R::Operator => Allow,
            R::User | R::ReadOnly => Deny,
        },

        // 文件权限最终由 Helper 以目标 UID/GID 判定；这里只做角色级门禁：
        // 只读角色不能写入，但仍可浏览自己有权限的目录。
        P::FileRead => Allow,
        P::FileWrite => match role {
            R::Administrator | R::Operator | R::User => Allow,
            R::ReadOnly => Deny,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readonly_can_only_view() {
        assert!(allows(Role::ReadOnly, Permission::SystemView).is_allowed());
        assert!(allows(Role::ReadOnly, Permission::StorageView).is_allowed());
        assert!(!allows(Role::ReadOnly, Permission::StorageDestructive).is_allowed());
        assert!(!allows(Role::ReadOnly, Permission::ConfigView).is_allowed());
    }

    #[test]
    fn only_administrator_can_destroy() {
        assert_eq!(
            allows(Role::Administrator, Permission::StorageDestructive),
            Scope::Allow
        );
        for role in [Role::Operator, Role::User, Role::ReadOnly] {
            assert_eq!(allows(role, Permission::StorageDestructive), Scope::Deny);
        }
    }

    #[test]
    fn operator_cannot_edit_config_but_can_view_it() {
        assert!(allows(Role::Operator, Permission::ConfigView).is_allowed());
        assert_eq!(allows(Role::Operator, Permission::ConfigEdit), Scope::Deny);
        assert_eq!(
            allows(Role::Administrator, Permission::ConfigEdit),
            Scope::Allow
        );
    }

    #[test]
    fn operator_is_scoped_for_user_management() {
        assert_eq!(
            allows(Role::Operator, Permission::UserManage),
            Scope::Scoped
        );
    }
}
