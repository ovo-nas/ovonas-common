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

use crate::auth::Role;
use crate::config::Config;
use crate::error::{Problem, codes};
use crate::ids::{RequestId, TicketId};
use crate::secret::SecretString;

/// 高危操作类型。授权令牌绑定操作类型，跨类型不可用（§21.1）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    StoragePoolCreate,
    /// 显式导入已有文件系统（§21.3：绝不自动接管）。
    StoragePoolImport,
    StoragePoolDelete,
    StoragePoolDestroy,
    StoragePoolUnmount,
    DiskWipe,
    StorageDiskPartition,
    FilesystemCheck,
    BtrfsDeviceAdd,
    BtrfsDeviceRemove,
    Mount,
    Unmount,
    AppInstall,
    AppUpdate,
    AppUninstall,
    ConfigRestore,
    /// 删除文件或目录（移入回收站，高危：误删后仍需恢复路径）。
    FileDelete,
    /// 永久删除（清空回收站 / 单条永久删除），比 [`Self::FileDelete`] 更高危。
    FilePurge,
    UserCreate,
    UserUpdate,
    UserDelete,
    GroupCreate,
    GroupDelete,
    RuntimeInstall,
    /// 用户态 Podman 容器生命周期操作（必须携带一次性票据）。
    ContainerStart,
    ContainerStop,
    ContainerRestart,
    ContainerRemove,
    /// 删除用户态 Podman 镜像（必须携带一次性票据）。
    ImageRemove,
    ContainerCreate,
    ImagePull,
    ComposeManage,
    NetworkManage,
    /// 确认网络 commit-confirm 变更（保留新配置）。
    NetworkConfirm,
    /// 立即回滚网络 commit-confirm 变更。
    NetworkRollback,
    RuntimeSettings,
    /// 清空审计日志（只删 Core 审计表与 JSONL 文件）。
    AuditClear,
    /// 修改审计归档策略或手动触发归档。
    AuditArchive,
    /// 修改映射用户的宿主 Linux 账号密码（`chpasswd`）。
    UserSetPassword,
    /// 修改映射用户的 Samba 密码（`smbpasswd`）。
    SmbSetPassword,
    /// 创建/确认 ovoNAS 用户对应的宿主 Linux 账号（`useradd`/`groupadd`）。
    LinuxUserEnsure,
    /// 同步修改宿主 Linux 账号的用户名 / UID / GID（`usermod`/`groupmod`）。
    LinuxUserSync,
    /// 删除 ovoNAS 用户对应的宿主 Linux 账号（`userdel`/`groupdel`）。
    LinuxUserDelete,
    /// 删除 Helper 身份映射。
    IdentityRemove,
    /// 应用 Samba 共享配置并重载（重写 include 文件）。
    SmbApply,
    /// 以 root 写回宿主 `config.toml`（白名单键）。
    ConfigPatch,
}

impl OperationKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StoragePoolCreate => "storage.pool.create",
            Self::StoragePoolImport => "storage.pool.import",
            Self::StoragePoolDelete => "storage.pool.delete",
            Self::StoragePoolDestroy => "storage.pool.destroy",
            Self::StoragePoolUnmount => "storage.pool.unmount",
            Self::DiskWipe => "storage.disk.wipe",
            Self::StorageDiskPartition => "storage.disk.partition",
            Self::FilesystemCheck => "storage.filesystem.check",
            Self::BtrfsDeviceAdd => "storage.btrfs.device_add",
            Self::BtrfsDeviceRemove => "storage.btrfs.device_remove",
            Self::Mount => "storage.mount",
            Self::Unmount => "storage.unmount",
            Self::AppInstall => "app.install",
            Self::AppUpdate => "app.update",
            Self::AppUninstall => "app.uninstall",
            Self::ConfigRestore => "config.restore",
            Self::FileDelete => "file.delete",
            Self::FilePurge => "file.purge",
            Self::UserCreate => "user.create",
            Self::UserUpdate => "user.update",
            Self::UserDelete => "user.delete",
            Self::GroupCreate => "group.create",
            Self::GroupDelete => "group.delete",
            Self::RuntimeInstall => "runtime.install",
            Self::ContainerStart => "container.start",
            Self::ContainerStop => "container.stop",
            Self::ContainerRestart => "container.restart",
            Self::ContainerRemove => "container.remove",
            Self::ImageRemove => "image.remove",
            Self::ContainerCreate => "container.create",
            Self::ImagePull => "image.pull",
            Self::ComposeManage => "compose.manage",
            Self::NetworkManage => "network.manage",
            Self::NetworkConfirm => "network.confirm",
            Self::NetworkRollback => "network.rollback",
            Self::RuntimeSettings => "runtime.settings",
            Self::AuditClear => "audit.clear",
            Self::AuditArchive => "audit.archive",
            Self::UserSetPassword => "user.set_password",
            Self::SmbSetPassword => "smb.set_password",
            Self::LinuxUserEnsure => "linux.user.ensure",
            Self::LinuxUserSync => "linux.user.sync",
            Self::LinuxUserDelete => "linux.user.delete",
            Self::IdentityRemove => "identity.remove",
            Self::SmbApply => "smb.apply",
            Self::ConfigPatch => "config.patch",
        }
    }

    /// 该操作类型是否允许由给定角色发起二次认证（Helper 与 Core 共用同一张表）。
    ///
    /// * 系统级配置 / 用户生命周期 / 存储销毁 / 审计：仅 Administrator；
    /// * 挂载控制 / 共享配置 / 应用管理：Administrator 或 Operator；
    /// * 文件与本人容器/镜像操作：所有非只读角色（`ReadOnly` 不能签发变更票据）。
    #[must_use]
    pub fn allowed_for_role(self, role: Role) -> bool {
        use OperationKind as Op;
        match self {
            Op::StoragePoolCreate
            | Op::StoragePoolImport
            | Op::StoragePoolDelete
            | Op::StoragePoolDestroy
            | Op::DiskWipe
            | Op::StorageDiskPartition
            | Op::FilesystemCheck
            | Op::ConfigRestore
            | Op::UserCreate
            | Op::UserUpdate
            | Op::UserDelete
            | Op::UserSetPassword
            | Op::SmbSetPassword
            | Op::LinuxUserEnsure
            | Op::LinuxUserSync
            | Op::LinuxUserDelete
            | Op::IdentityRemove
            | Op::ConfigPatch
            | Op::NetworkManage
            | Op::NetworkConfirm
            | Op::NetworkRollback
            | Op::RuntimeInstall
            | Op::AuditClear
            | Op::AuditArchive
            | Op::GroupCreate
            | Op::GroupDelete => role == Role::Administrator,
            Op::Mount
            | Op::Unmount
            | Op::BtrfsDeviceAdd
            | Op::BtrfsDeviceRemove
            | Op::StoragePoolUnmount
            | Op::AppInstall
            | Op::AppUpdate
            | Op::AppUninstall
            | Op::SmbApply
            | Op::RuntimeSettings => matches!(role, Role::Administrator | Role::Operator),
            Op::FileDelete
            | Op::FilePurge
            | Op::ContainerStart
            | Op::ContainerStop
            | Op::ContainerRestart
            | Op::ContainerRemove
            | Op::ImageRemove
            | Op::ContainerCreate
            | Op::ImagePull
            | Op::ComposeManage => !matches!(role, Role::ReadOnly),
        }
    }
}

/// 票据主体：发起二次认证（或首次安装引导）的 ovoNAS 用户快照。
///
/// Helper 在签发时写入并签名；消费时重新对照自己的 identity map 与角色策略，
/// 防止把 A 用户的票据用于 B 用户，或普通用户票据用于系统级操作。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketSubject {
    pub user_id: i64,
    pub username: String,
    pub uid: u32,
    pub role: Role,
    /// 首次安装引导主体（setup token 签发），不在 identity map 中。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bootstrap: bool,
}

impl TicketSubject {
    #[must_use]
    pub fn user(user_id: i64, username: impl Into<String>, uid: u32, role: Role) -> Self {
        Self {
            user_id,
            username: username.into(),
            uid,
            role,
            bootstrap: false,
        }
    }

    #[must_use]
    pub fn bootstrap() -> Self {
        Self {
            user_id: 0,
            username: "setup".to_owned(),
            uid: 0,
            role: Role::Administrator,
            bootstrap: true,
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
    /// 发票据时的主体快照（旧票据/向后兼容场景可为空，但消费方必须拒绝空主体）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<TicketSubject>,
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
    /// 把经过 PAM 校验的一次性主票据换成若干张短时子票据（仅限同一用户/同一备案流程）。
    TicketDelegate(TicketDelegateParams),
    GetSystemMetrics(GetSystemMetricsParams),
    GetNetworkInfo(GetNetworkInfoParams),
    /// 网络配置（commit-confirm）：写入 systemd-networkd/resolved/性能配置，
    /// 120 秒内未确认自动回滚。
    NetworkConfigure(NetworkConfigureParams),
    NetworkConfirm(NetworkConfirmParams),
    NetworkRollback(NetworkRollbackParams),
    GetServiceStatus(GetServiceStatusParams),
    CheckDependencies(CheckDependenciesParams),
    // ---- 用户映射（Helper 持有，文件 RPC 以它为准）----
    IdentityPut(IdentityPutParams),
    IdentityRemove(IdentityRemoveParams),
    IdentityList(IdentityListParams),
    /// 用映射的宿主机 Linux 账号 PAM 校验 ovoNAS 登录密码（登录/WebDAV/FTP）。
    UserAuthenticate(UserAuthenticateParams),
    /// 通过 Helper `chpasswd` 修改映射宿主机 Linux 账号的密码。
    UserSetPassword(UserSetPasswordParams),
    /// 创建/确认 ovoNAS 用户对应的 Linux 系统账号（useradd/groupadd）。
    LinuxUserEnsure(LinuxUserEnsureParams),
    /// 同步修改 ovoNAS 用户名与 UID/GID 到 Linux 系统账号（usermod/groupmod/groupadd）。
    LinuxUserSync(LinuxUserSyncParams),
    /// 删除 ovoNAS 用户对应的 Linux 系统账号（userdel/groupdel）。
    LinuxUserDelete(LinuxUserDeleteParams),
    /// 查询宿主机下一个可用的 Linux UID/GID（供创建用户自动分配）。
    LinuxUserNextIds(LinuxUserNextIdsParams),
    /// 校验首次安装令牌（root 0600 的 /var/lib/ovonas/setup-token）。
    SetupTokenVerify(SetupTokenVerifyParams),
    // ---- 共享：SMB 配置应用（WebDAV/FTP 在 Core 内运行）----
    SmbApply(SmbApplyParams),
    SmbSetPassword(SmbSetPasswordParams),
    /// 设置写回：Helper 以 root 校验白名单并原子写入 `config.toml`。
    ConfigPatch(ConfigPatchParams),
    // ---- P4 运行时（只读探测）----
    GetRuntimeStatus(GetRuntimeStatusParams),
    RuntimeListContainers(RuntimeListContainersParams),
    RuntimeContainerLogs(RuntimeContainerLogsParams),
    RuntimeContainerAction(RuntimeContainerActionParams),
    RuntimeListImages(RuntimeListImagesParams),
    RuntimeImageRemove(RuntimeImageRemoveParams),
    RuntimeContainerCreate(RuntimeContainerCreateParams),
    RuntimeImagePull(RuntimeImagePullParams),
    RuntimeComposeList(RuntimeComposeListParams),
    RuntimeComposeAction(RuntimeComposeActionParams),
    /// 应用商店安装/更新/卸载（固定项目名 + 安全子集 Compose）。
    AppInstall(AppDeployParams),
    AppUpdate(AppDeployParams),
    AppUninstall(AppUninstallParams),
    RuntimeNetworkList(RuntimeNetworkListParams),
    RuntimeNetworkAction(RuntimeNetworkActionParams),
    RuntimePreferencesGet(RuntimePreferencesGetParams),
    RuntimePreferencesSetMirrors(RuntimePreferencesSetMirrorsParams),
    RuntimePreferencesSetProxy(RuntimePreferencesSetProxyParams),
    RuntimePreferencesSetService(RuntimePreferencesSetServiceParams),
    RuntimePreferencesSetStorage(RuntimePreferencesSetStorageParams),
    RuntimeAutostart(RuntimeAutostartParams),
    // ---- P2 存储：只读 ----
    StorageListDevices(StorageListDevicesParams),
    // ---- P2 存储：高危（必须携带一次性授权）----
    StorageCreatePool(StorageCreatePoolParams),
    StorageImportPool(StorageImportPoolParams),
    StorageMount(StorageMountParams),
    StorageUnmount(StorageUnmountParams),
    StorageAutoUnmount(StorageAutoUnmountParams),
    StorageAutoMount(StorageAutoMountParams),
    StorageScrub(StorageScrubParams),
    StorageBtrfsDeviceAdd(StorageBtrfsDeviceAddParams),
    StorageDestroyPool(StorageDestroyPoolParams),
    StorageWipeDevice(StorageWipeDeviceParams),
    StorageDiskPartition(StoragePartitionDiskParams),
    // ---- P3 文件：全部经 Helper，以目标 UID/GID 执行（ADR-0003）----
    FileList(FileListParams),
    FileStat(FileStatParams),
    FileMkdir(FileMkdirParams),
    FileDelete(FileDeleteParams),
    FileTrash(FileTrashParams),
    FileTrashList(FileTrashListParams),
    FileTrashRestore(FileTrashRestoreParams),
    FileTrashPurge(FileTrashPurgeParams),
    FileTrashEmpty(FileTrashEmptyParams),
    FilePurge(FilePurgeParams),
    FilePurgeBatch(FilePurgeBatchParams),
    FileWriteOpen(FileWriteOpenParams),
    FileWriteChunk(FileWriteChunkParams),
    FileWriteClose(FileWriteCloseParams),
    FileWriteAbort(FileWriteAbortParams),
    FileReadOpen(FileReadOpenParams),
    FileReadChunk(FileReadChunkParams),
    FileReadClose(FileReadCloseParams),
    FileRename(FileRenameParams),
}

/// 白名单方法名（用于未知方法识别与审计）。
pub const KNOWN_METHODS: &[&str] = &[
    "ping",
    "get_system_info",
    "verify_password",
    "consume_ticket",
    "ticket_delegate",
    "get_system_metrics",
    "get_network_info",
    "network_configure",
    "network_confirm",
    "network_rollback",
    "get_service_status",
    "check_dependencies",
    "identity_put",
    "identity_remove",
    "identity_list",
    "user_authenticate",
    "user_set_password",
    "linux_user_ensure",
    "linux_user_sync",
    "linux_user_delete",
    "linux_user_next_ids",
    "setup_token_verify",
    "smb_apply",
    "smb_set_password",
    "config_patch",
    "get_runtime_status",
    "runtime_list_containers",
    "runtime_container_logs",
    "runtime_container_action",
    "runtime_list_images",
    "runtime_image_remove",
    "runtime_container_create",
    "runtime_image_pull",
    "runtime_compose_list",
    "runtime_compose_action",
    "app_install",
    "app_update",
    "app_uninstall",
    "runtime_network_list",
    "runtime_network_action",
    "runtime_preferences_get",
    "runtime_preferences_set_mirrors",
    "runtime_preferences_set_proxy",
    "runtime_preferences_set_service",
    "runtime_preferences_set_storage",
    "runtime_autostart",
    "storage_list_devices",
    "storage_create_pool",
    "storage_import_pool",
    "storage_mount",
    "storage_unmount",
    "storage_auto_unmount",
    "storage_auto_mount",
    "storage_scrub",
    "storage_btrfs_device_add",
    "storage_destroy_pool",
    "storage_wipe_device",
    "storage_disk_partition",
    "file_list",
    "file_stat",
    "file_mkdir",
    "file_delete",
    "file_trash",
    "file_trash_list",
    "file_trash_restore",
    "file_trash_purge",
    "file_trash_empty",
    "file_purge",
    "file_purge_batch",
    "file_write_open",
    "file_write_chunk",
    "file_write_close",
    "file_write_abort",
    "file_read_open",
    "file_read_chunk",
    "file_read_close",
    "file_rename",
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
            Self::TicketDelegate(params) => Some(params.ticket.clone()),
            Self::IdentityPut(params) => params.ticket.clone(),
            Self::IdentityRemove(params) => params.ticket.clone(),
            Self::UserSetPassword(params) => Some(params.ticket.clone()),
            Self::LinuxUserEnsure(params) => Some(params.ticket.clone()),
            Self::LinuxUserSync(params) => Some(params.ticket.clone()),
            Self::LinuxUserDelete(params) => Some(params.ticket.clone()),
            Self::SmbApply(params) => params.ticket.clone(),
            Self::SmbSetPassword(params) => Some(params.ticket.clone()),
            Self::ConfigPatch(params) => Some(params.ticket.clone()),
            Self::StorageCreatePool(params) => Some(params.ticket.clone()),
            Self::StorageImportPool(params) => Some(params.ticket.clone()),
            Self::StorageMount(params) => Some(params.ticket.clone()),
            Self::StorageUnmount(params) => Some(params.ticket.clone()),
            Self::StorageScrub(params) => Some(params.ticket.clone()),
            Self::StorageBtrfsDeviceAdd(params) => Some(params.ticket.clone()),
            Self::StorageDestroyPool(params) => Some(params.ticket.clone()),
            Self::StorageWipeDevice(params) => Some(params.ticket.clone()),
            Self::StorageDiskPartition(params) => Some(params.ticket.clone()),
            Self::RuntimeContainerAction(params) => Some(params.ticket.clone()),
            Self::RuntimeImageRemove(params) => Some(params.ticket.clone()),
            Self::RuntimeContainerCreate(params) => Some(params.ticket.clone()),
            Self::RuntimeImagePull(params) => Some(params.ticket.clone()),
            Self::RuntimeComposeAction(params) => Some(params.ticket.clone()),
            Self::AppInstall(params) | Self::AppUpdate(params) => Some(params.ticket.clone()),
            Self::AppUninstall(params) => Some(params.ticket.clone()),
            Self::NetworkConfigure(params) => Some(params.ticket.clone()),
            Self::NetworkConfirm(params) => Some(params.ticket.clone()),
            Self::NetworkRollback(params) => Some(params.ticket.clone()),
            Self::RuntimeNetworkAction(params) => Some(params.ticket.clone()),
            Self::RuntimePreferencesSetMirrors(params) => Some(params.ticket.clone()),
            Self::RuntimePreferencesSetProxy(params) => Some(params.ticket.clone()),
            Self::RuntimePreferencesSetService(params) => Some(params.ticket.clone()),
            Self::RuntimePreferencesSetStorage(params) => Some(params.ticket.clone()),
            Self::FileDelete(params) => Some(params.ticket.clone()),
            Self::FileTrashPurge(params) => Some(params.ticket.clone()),
            Self::FileTrashEmpty(params) => Some(params.ticket.clone()),
            Self::FilePurge(params) => Some(params.ticket.clone()),
            Self::FilePurgeBatch(params) => Some(params.ticket.clone()),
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
            Self::TicketDelegate(_) => "ticket_delegate",
            Self::GetSystemMetrics(_) => "get_system_metrics",
            Self::GetNetworkInfo(_) => "get_network_info",
            Self::NetworkConfigure(_) => "network_configure",
            Self::NetworkConfirm(_) => "network_confirm",
            Self::NetworkRollback(_) => "network_rollback",
            Self::GetServiceStatus(_) => "get_service_status",
            Self::CheckDependencies(_) => "check_dependencies",
            Self::IdentityPut(_) => "identity_put",
            Self::IdentityRemove(_) => "identity_remove",
            Self::IdentityList(_) => "identity_list",
            Self::UserAuthenticate(_) => "user_authenticate",
            Self::UserSetPassword(_) => "user_set_password",
            Self::LinuxUserEnsure(_) => "linux_user_ensure",
            Self::LinuxUserSync(_) => "linux_user_sync",
            Self::LinuxUserDelete(_) => "linux_user_delete",
            Self::LinuxUserNextIds(_) => "linux_user_next_ids",
            Self::SetupTokenVerify(_) => "setup_token_verify",
            Self::SmbApply(_) => "smb_apply",
            Self::SmbSetPassword(_) => "smb_set_password",
            Self::ConfigPatch(_) => "config_patch",
            Self::GetRuntimeStatus(_) => "get_runtime_status",
            Self::RuntimeListContainers(_) => "runtime_list_containers",
            Self::RuntimeContainerLogs(_) => "runtime_container_logs",
            Self::RuntimeContainerAction(_) => "runtime_container_action",
            Self::RuntimeListImages(_) => "runtime_list_images",
            Self::RuntimeImageRemove(_) => "runtime_image_remove",
            Self::RuntimeContainerCreate(_) => "runtime_container_create",
            Self::RuntimeImagePull(_) => "runtime_image_pull",
            Self::RuntimeComposeList(_) => "runtime_compose_list",
            Self::RuntimeComposeAction(_) => "runtime_compose_action",
            Self::AppInstall(_) => "app_install",
            Self::AppUpdate(_) => "app_update",
            Self::AppUninstall(_) => "app_uninstall",
            Self::RuntimeNetworkList(_) => "runtime_network_list",
            Self::RuntimeNetworkAction(_) => "runtime_network_action",
            Self::RuntimePreferencesGet(_) => "runtime_preferences_get",
            Self::RuntimePreferencesSetMirrors(_) => "runtime_preferences_set_mirrors",
            Self::RuntimePreferencesSetProxy(_) => "runtime_preferences_set_proxy",
            Self::RuntimePreferencesSetService(_) => "runtime_preferences_set_service",
            Self::RuntimePreferencesSetStorage(_) => "runtime_preferences_set_storage",
            Self::RuntimeAutostart(_) => "runtime_autostart",
            Self::StorageListDevices(_) => "storage_list_devices",
            Self::StorageCreatePool(_) => "storage_create_pool",
            Self::StorageImportPool(_) => "storage_import_pool",
            Self::StorageMount(_) => "storage_mount",
            Self::StorageUnmount(_) => "storage_unmount",
            Self::StorageAutoUnmount(_) => "storage_auto_unmount",
            Self::StorageAutoMount(_) => "storage_auto_mount",
            Self::StorageScrub(_) => "storage_scrub",
            Self::StorageBtrfsDeviceAdd(_) => "storage_btrfs_device_add",
            Self::StorageDestroyPool(_) => "storage_destroy_pool",
            Self::StorageWipeDevice(_) => "storage_wipe_device",
            Self::StorageDiskPartition(_) => "storage_disk_partition",
            Self::FileList(_) => "file_list",
            Self::FileStat(_) => "file_stat",
            Self::FileMkdir(_) => "file_mkdir",
            Self::FileDelete(_) => "file_delete",
            Self::FileTrash(_) => "file_trash",
            Self::FileTrashList(_) => "file_trash_list",
            Self::FileTrashRestore(_) => "file_trash_restore",
            Self::FileTrashPurge(_) => "file_trash_purge",
            Self::FileTrashEmpty(_) => "file_trash_empty",
            Self::FilePurge(_) => "file_purge",
            Self::FilePurgeBatch(_) => "file_purge_batch",
            Self::FileWriteOpen(_) => "file_write_open",
            Self::FileWriteChunk(_) => "file_write_chunk",
            Self::FileWriteClose(_) => "file_write_close",
            Self::FileWriteAbort(_) => "file_write_abort",
            Self::FileReadOpen(_) => "file_read_open",
            Self::FileReadChunk(_) => "file_read_chunk",
            Self::FileReadClose(_) => "file_read_close",
            Self::FileRename(_) => "file_rename",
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
    TicketDelegated(TicketDelegation),
    SystemMetrics(SystemMetrics),
    NetworkInfo(Box<NetworkInfo>),
    NetworkConfigured(NetworkConfigureResult),
    NetworkConfirmed(NetworkConfirmResult),
    NetworkRolledBack(NetworkRollbackResult),
    ServiceStatus(ServiceStatusList),
    Dependencies(DependencyReport),
    Identity(IdentityOperationResult),
    UserAuthenticated(UserAuthResult),
    UserPasswordChanged(UserPasswordResult),
    LinuxUser(LinuxUserResult),
    LinuxUserIds(LinuxUserIdsResult),
    SetupToken(SetupTokenResult),
    Smb(SmbApplyResult),
    SmbPassword(SmbPasswordResult),
    Config(Box<ConfigPatchResult>),
    RuntimeStatus(RuntimeStatus),
    RuntimeContainers(ContainerList),
    RuntimeLogs(ContainerLogs),
    RuntimeAction(RuntimeActionOutcome),
    RuntimeImages(RuntimeImageList),
    RuntimeImageAction(ImageRemoveOutcome),
    RuntimeContainerCreated(RuntimeContainerCreated),
    RuntimeImagePulled(ImagePullOutcome),
    RuntimeComposeProjects(ComposeProjectList),
    RuntimeComposeAction(ComposeOutcome),
    AppLifecycle(AppLifecycleOutcome),
    RuntimeNetworks(RuntimeNetworkList),
    RuntimeNetworkAction(NetworkOutcome),
    RuntimePreferences(RuntimePreferences),
    RuntimeAutostart(AutostartOutcome),
    StorageDevices(StorageDeviceList),
    StorageOperation(StorageOperationOutcome),
    File(FileOperationResult),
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// 一次复合操作中需要的子票据声明（op + 目标 + 规范化摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketRequest {
    pub op: OperationKind,
    pub target: String,
    pub operation_digest: String,
}

/// 把主票据兑换为若干张绑定子操作的短时一次性票据。
///
/// 仅限用户生命周期等复合操作使用；Helper 会先用 `verify_and_consume`
/// 消费主票据并校验主体/角色，再按固定白名单限定可委派的子操作与目标。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketDelegateParams {
    #[serde(flatten)]
    pub ticket: TicketUse,
    pub children: Vec<TicketRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketDelegation {
    pub tickets: Vec<TicketGrant>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_mbps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplex: Option<String>,
    #[serde(default)]
    pub oper_state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carrier: Option<bool>,
}

/// 一条默认网关/多网关路由。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkGateway {
    pub interface: String,
    /// `ipv4` / `ipv6`。
    pub family: String,
    pub gateway: String,
    pub metric: u32,
}

/// 单个接口的持久化网络配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInterfaceConfig {
    pub name: String,
    pub mtu: u32,
    /// `dhcp` / `static` / `disabled`。
    pub ipv4_mode: String,
    /// 静态 IPv4 CIDR（如 `192.168.1.10/24`）；DHCP/禁用时为空。
    #[serde(default)]
    pub ipv4_addresses: Vec<String>,
    /// `dhcp` / `static` / `disabled`；`dhcp` 表示 SLAAC + DHCPv6 自动获取。
    pub ipv6_mode: String,
    /// 静态 IPv6 CIDR；自动/禁用时为空。
    #[serde(default)]
    pub ipv6_addresses: Vec<String>,
}

impl Default for NetworkInterfaceConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            mtu: 1500,
            ipv4_mode: "dhcp".to_owned(),
            ipv4_addresses: Vec::new(),
            ipv6_mode: "dhcp".to_owned(),
            ipv6_addresses: Vec::new(),
        }
    }
}

/// DNS 配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkDnsConfig {
    /// `auto`（使用 DHCP/RA 下发的 DNS）/ `manual`（使用下方 servers）。
    pub mode: String,
    #[serde(default)]
    pub servers: Vec<String>,
    #[serde(default)]
    pub search_domains: Vec<String>,
    /// `none` / `dot`（systemd-resolved DNS-over-TLS）/ `doh`（Core 本地 DoH 代理）。
    pub encryption: String,
    /// DoT 的 TLS SNI 主机名（可选）。
    #[serde(default)]
    pub tls_hostname: String,
    /// DoH 提供方：`cloudflare` / `google` / `quad9`（encryption=doh 时使用）。
    #[serde(default)]
    pub doh_provider: String,
}

impl Default for NetworkDnsConfig {
    fn default() -> Self {
        Self {
            mode: "auto".to_owned(),
            servers: Vec::new(),
            search_domains: Vec::new(),
            encryption: "none".to_owned(),
            tls_hostname: String::new(),
            doh_provider: String::new(),
        }
    }
}

/// 可持久化的网络配置（由 Helper 写入 `/etc/ovonas/network.json` 并生成系统配置）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConfig {
    #[serde(default)]
    pub interfaces: Vec<NetworkInterfaceConfig>,
    #[serde(default)]
    pub gateways: Vec<NetworkGateway>,
    #[serde(default)]
    pub dns: NetworkDnsConfig,
    #[serde(default = "default_performance_mode")]
    pub performance_mode: String,
}

fn default_performance_mode() -> String {
    "balanced".to_owned()
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            interfaces: Vec::new(),
            gateways: Vec::new(),
            dns: NetworkDnsConfig::default(),
            performance_mode: default_performance_mode(),
        }
    }
}

/// 待确认的网络变更（commit-confirm）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPendingChange {
    pub change_id: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub config: NetworkConfig,
}

/// 网络配置快照。只读；配置写入走 commit-confirm（见 [`NetworkConfigureParams`]）。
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
    #[serde(default)]
    pub gateways: Vec<NetworkGateway>,
    #[serde(default)]
    pub dns_over_tls: bool,
    #[serde(default)]
    pub dns_encryption: String,
    #[serde(default = "default_performance_mode")]
    pub performance_mode: String,
    #[serde(default)]
    pub config: NetworkConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_change: Option<NetworkPendingChange>,
}

/// `network_configure` 参数：完整配置 + `network.manage` 一次性票据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConfigureParams {
    pub config: NetworkConfig,
    pub ticket: TicketUse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConfigureResult {
    pub change_id: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub config: NetworkConfig,
    /// 被修改/重建配置的接口名。
    #[serde(default)]
    pub changed_interfaces: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConfirmParams {
    pub change_id: String,
    pub ticket: TicketUse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConfirmResult {
    pub change_id: String,
    pub confirmed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkRollbackParams {
    #[serde(default)]
    pub change_id: Option<String>,
    pub ticket: TicketUse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkRollbackResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_id: Option<String>,
    pub rolled_back: bool,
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

// ---------------------------------------------------------------------------
// Helper 侧用户映射（ADR-0003）
//
// Core 的用户表是业务身份；Helper 需要一份**由自己持有**的 user_id → 宿主机
// UID/GID 映射，不能直接相信 Core 在文件 RPC 里传来的 uid/gid。
// ---------------------------------------------------------------------------

/// 一条用户映射。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityEntry {
    pub user_id: i64,
    pub uid: u32,
    pub gid: u32,
    pub username: String,
    /// 该用户的角色；由受票据保护的 `identity_put` 同步。
    /// 旧版本 `identity.map` 没有该字段时保持 `None`（按最低权限处理，可一次性回填）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
}

/// 新增/更新映射。
///
/// 新映射或映射变化必须携带与目标字段绑定的重新认证票据；Helper 会从
/// `entry` 重新计算摘要校验，不信任 Core 传入的摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityPutParams {
    pub entry: IdentityEntry,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<TicketUse>,
}

/// 首次安装令牌校验参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupTokenVerifyParams {
    pub token: String,
    /// 首次安装引导时请求的子操作票据（只有令牌有效且身份映射为空时签发）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<TicketRequest>,
}

/// 首次安装令牌校验结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupTokenResult {
    pub valid: bool,
    /// 引导子票据（按 `children` 顺序返回）；普通校验时为空。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tickets: Vec<TicketGrant>,
}

/// 查询下一个可用 Linux UID/GID 参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxUserNextIdsParams {
    pub start: u32,
}

/// 可用的 Linux UID/GID（两者相同且均未被占用）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxUserIdsResult {
    pub uid: u32,
    pub gid: u32,
}

/// 创建/确认 Linux 系统账号参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxUserEnsureParams {
    pub user_id: i64,
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    /// 新用户的角色（随票据绑定，创建完成后写入 Helper 身份映射）。
    pub role: Role,
    /// 绑定 user_id + username + uid/gid + 角色的一次性票据。
    pub ticket: TicketUse,
}

/// 同步 Linux 系统账号改名 / UID / GID 参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxUserSyncParams {
    pub user_id: i64,
    pub old_username: String,
    pub new_username: String,
    pub old_uid: u32,
    pub old_gid: u32,
    pub new_uid: u32,
    pub new_gid: u32,
    /// 绑定 user_id + 旧/新身份的一次性票据。
    pub ticket: TicketUse,
}

/// 删除 Linux 系统账号参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxUserDeleteParams {
    pub user_id: i64,
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    /// 绑定 user_id + username + uid/gid 的一次性票据。
    pub ticket: TicketUse,
}

/// Linux 系统账号同步结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxUserResult {
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    /// ensure/sync 是否实际修改了宿主机账号；delete 是否实际删除了账号。
    pub changed: bool,
}

/// 登录密码校验参数：Core 用户名 + 明文密码；Helper 解析其映射的 Linux 账号并用 PAM 校验。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserAuthenticateParams {
    pub username: String,
    pub password: SecretString,
}

/// 登录口令校验成功结果（不含密码）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserAuthResult {
    pub user_id: i64,
    pub uid: u32,
    pub gid: u32,
    pub username: String,
    /// 实际通过 PAM 校验的宿主机 Linux 用户名（由 UID 反查）。
    pub host_username: String,
}

/// 修改映射宿主机 Linux 账号密码参数。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserSetPasswordParams {
    pub user_id: i64,
    pub password: SecretString,
    /// 绑定 user_id + username/uid + 新密码摘要的一次性票据。
    pub ticket: TicketUse,
}

/// Linux 密码修改结果（不含密码）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPasswordResult {
    pub user_id: i64,
    pub username: String,
    pub host_username: String,
}

/// 删除映射。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityRemoveParams {
    pub user_id: i64,
    /// Core 用户表中的用户名（与 user_id 一起绑定票据摘要）。
    #[serde(default)]
    pub username: String,
    /// 映射存在时必须携带的一次性票据；映射不存在时为幂等空操作。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<TicketUse>,
}

/// 列出映射（用于 Core 启动对账与排障）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityListParams {}

/// `get_runtime_status` 参数：Helper 按 `user_id` 解析映射的 Linux 账号，
/// 以该用户的 rootless 命名空间执行探测。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetRuntimeStatusParams {
    pub user_id: i64,
}

/// `runtime_list_containers` 参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeListContainersParams {
    pub user_id: i64,
}

/// 用户态 Podman 非破坏性读取（容器日志）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeContainerLogsParams {
    pub user_id: i64,
    pub container_id: String,
}

/// 容器生命周期操作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerAction {
    Start,
    Stop,
    Restart,
    Remove,
}

impl ContainerAction {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Remove => "remove",
        }
    }

    #[must_use]
    pub fn operation_kind(self) -> OperationKind {
        match self {
            Self::Start => OperationKind::ContainerStart,
            Self::Stop => OperationKind::ContainerStop,
            Self::Restart => OperationKind::ContainerRestart,
            Self::Remove => OperationKind::ContainerRemove,
        }
    }

    /// 解析用户/前端传入的动作字符串。
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "start" => Some(Self::Start),
            "stop" => Some(Self::Stop),
            "restart" => Some(Self::Restart),
            "remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

/// `runtime_container_action` 参数：必须携带绑定容器 ID 与动作的一次性票据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeContainerActionParams {
    pub user_id: i64,
    pub container_id: String,
    pub action: ContainerAction,
    pub ticket: TicketUse,
}

/// 容器日志结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerLogs {
    pub container_id: String,
    pub logs: String,
    pub truncated: bool,
}

/// 容器生命周期操作结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeActionOutcome {
    pub container_id: String,
    pub action: ContainerAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// 用户态 Podman 镜像列表参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeListImagesParams {
    pub user_id: i64,
}

/// 用户态 Podman 镜像条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeImageInfo {
    pub id: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeImageList {
    pub items: Vec<RuntimeImageInfo>,
}

/// 删除镜像参数（必须携带绑定镜像 ID 的一次性票据）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeImageRemoveParams {
    pub user_id: i64,
    pub image_id: String,
    pub ticket: TicketUse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageRemoveOutcome {
    pub image_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

// ---- 容器创建 / 镜像拉取 / Compose / 网络 / 偏好设置 ----

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeContainerCreateParams {
    pub user_id: i64,
    pub ticket: TicketUse,
    pub name: String,
    pub image: String,
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub volumes: Vec<String>,
    #[serde(default)]
    pub command: Vec<String>,
    pub restart: String,
    #[serde(default)]
    pub autostart: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeContainerCreated {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeImagePullParams {
    pub user_id: i64,
    pub ticket: TicketUse,
    pub image: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImagePullOutcome {
    pub image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeComposeListParams {
    pub user_id: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComposeProject {
    pub name: String,
    /// `running` / `partial` / `stopped`
    pub status: String,
    pub containers_total: u32,
    pub containers_running: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComposeProjectList {
    pub items: Vec<ComposeProject>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComposeAction {
    Up,
    Start,
    Stop,
    Restart,
    Down,
    Remove,
}

impl ComposeAction {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Down => "down",
            Self::Remove => "remove",
        }
    }

    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "up" => Some(Self::Up),
            "start" => Some(Self::Start),
            "stop" => Some(Self::Stop),
            "restart" => Some(Self::Restart),
            "down" => Some(Self::Down),
            "remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeComposeActionParams {
    pub user_id: i64,
    pub project: String,
    pub action: ComposeAction,
    /// `up` 时可附带新建/覆盖的 compose.yaml 内容。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose: Option<String>,
    /// Core 派生的受控 bind mount 根目录白名单（用户个人 UUID 存储目录），
    /// 不是用户自由输入；不参与用户确认摘要，由 Helper 独立做文件系统复验。
    #[serde(default)]
    pub bind_roots: Vec<String>,
    pub ticket: TicketUse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComposeOutcome {
    pub project: String,
    pub action: ComposeAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// 商店应用部署动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppAction {
    Install,
    Update,
    Uninstall,
}

impl AppAction {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Update => "update",
            Self::Uninstall => "uninstall",
        }
    }
}

/// 应用安装/更新载荷（Compose 内容由 Core 读取 catalog 并提供，摘要绑定其 SHA-256）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppDeployParams {
    pub user_id: i64,
    pub app_id: String,
    pub project: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    pub compose: String,
    pub compose_sha256: String,
    pub ticket: TicketUse,
}

/// 应用卸载载荷。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppUninstallParams {
    pub user_id: i64,
    pub app_id: String,
    pub project: String,
    pub ticket: TicketUse,
}

/// 应用生命周期执行结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppLifecycleOutcome {
    pub app_id: String,
    pub project: String,
    pub action: AppAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeNetworkListParams {
    pub user_id: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeNetwork {
    pub id: String,
    pub name: String,
    pub driver: String,
    #[serde(default)]
    pub subnets: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeNetworkList {
    pub items: Vec<RuntimeNetwork>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkAction {
    Create,
    Remove,
}

impl NetworkAction {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Remove => "remove",
        }
    }

    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "create" => Some(Self::Create),
            "remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeNetworkActionParams {
    pub user_id: i64,
    pub action: NetworkAction,
    pub name: String,
    pub ticket: TicketUse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkOutcome {
    pub name: String,
    pub action: NetworkAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimePreferencesGetParams {
    pub user_id: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxySettingsInput {
    pub enabled: bool,
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub username: String,
    /// `None` 表示保持原密码；`Some("")` 清除密码。
    #[serde(default)]
    pub password: Option<SecretString>,
    #[serde(default)]
    pub no_proxy: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySettingsView {
    pub enabled: bool,
    pub server: String,
    pub username: String,
    pub has_password: bool,
    pub no_proxy: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimePreferences {
    #[serde(default)]
    pub mirrors: Vec<String>,
    pub proxy: ProxySettingsView,
    pub service_enabled: bool,
    pub auto_start: bool,
    /// 选中的存储池 UUID；`None` 表示系统默认位置。
    #[serde(default)]
    pub storage_pool_id: Option<String>,
    /// 当前用户态 Podman graphroot（实际存储路径）。
    #[serde(default)]
    pub storage_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimePreferencesSetMirrorsParams {
    pub user_id: i64,
    pub mirrors: Vec<String>,
    pub ticket: TicketUse,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimePreferencesSetProxyParams {
    pub user_id: i64,
    pub proxy: ProxySettingsInput,
    pub ticket: TicketUse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimePreferencesSetServiceParams {
    pub user_id: i64,
    pub service_enabled: bool,
    pub auto_start: bool,
    pub ticket: TicketUse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimePreferencesSetStorageParams {
    pub user_id: i64,
    /// 存储池 UUID；`None` 表示切回系统默认位置。
    #[serde(default)]
    pub storage_pool_id: Option<String>,
    /// 由 Core 从存储池记录解析出的挂载点；Helper 独立校验。
    #[serde(default)]
    pub mount_path: Option<String>,
    pub ticket: TicketUse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeAutostartParams {
    pub user_id: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutostartOutcome {
    pub started: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComposeStatus {
    pub installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// 容器运行时状态（§7.2 / §7.3）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeStatus {
    /// 固定为 `podman`（v1 只支持 Podman 用户态）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    pub installed: bool,
    /// 用户态 Podman 可正常执行且不是 rootful。
    pub running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose: Option<ComposeStatus>,
    /// 用户态 Podman 没有守护进程 socket，因此永远为 None。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_path: Option<String>,
    /// rootless 用户存储目录（`$HOME/.local/share/containers/storage`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<DateTime<Utc>>,
}

/// 容器条目（§7.3）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContainerInfo {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    /// 是否带 `ovonas.managed=true` 标签（ovoNAS 创建/托管的服务容器）。
    #[serde(default)]
    pub managed: bool,
    /// Compose 项目名（可来自 `com.docker.compose.project` / `io.podman.compose.project`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// Compose 服务名。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// 容器使用的镜像 ID。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_id: Option<String>,
    /// 是否带 `ovonas.autostart=true` 标签（开机自动启动）。
    #[serde(default)]
    pub autostart: bool,
    /// 实时资源快照（`podman stats --no-stream`；读取失败时缺省）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats: Option<ContainerStats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ContainerStats {
    pub cpu_percent: f64,
    pub memory_bytes: u64,
    pub memory_limit_bytes: u64,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ContainerList {
    pub items: Vec<ContainerInfo>,
}

/// Samba 共享片段。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmbShareSpec {
    pub name: String,
    /// 宿主机绝对路径（存储池挂载点；按 Linux 文件权限隔离用户）。
    pub path: String,
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmbApplyParams {
    /// false：删除 include 文件并尝试 reload。
    pub enabled: bool,
    #[serde(default)]
    pub shares: Vec<SmbShareSpec>,
    /// 绑定 enabled + shares 的一次性票据；缺省仅当目标配置与现存文件完全一致时才允许。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<TicketUse>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmbApplyResult {
    pub config_path: String,
    pub reloaded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// 设置 SMB 密码（`smbpasswd -a -s <host_user>`；密码只用于 stdin，不落日志）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmbSetPasswordParams {
    pub user_id: i64,
    pub password: SecretString,
    /// 绑定 user_id + username/uid + 新密码摘要的一次性票据。
    pub ticket: TicketUse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmbPasswordResult {
    pub user_id: i64,
    pub username: String,
}

/// 设置写回请求：`patch` 只允许 `ovonas_common::settings::WRITABLE_KEYS` 中的键。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigPatchParams {
    pub patch: serde_json::Value,
    /// 绑定规范化 patch 内容的一次性票据。
    pub ticket: TicketUse,
}

/// 设置写回结果；`config` 是校验后的完整配置（Core 据此构造公开视图）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigPatchResult {
    pub updated: bool,
    pub restart_required: bool,
    pub config: Config,
}

/// 身份映射操作结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum IdentityOperationResult {
    Entry(IdentityEntry),
    Removed,
    Listing(Vec<IdentityEntry>),
}

/// 依赖类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyClass {
    /// 缺少会禁用核心功能（例如 ext4 文件系统创建）。
    Required,
    /// 缺少只禁用对应模块（SMB / SMART / 容器）。
    Optional,
    /// 建议安装，缺失时给出提示。
    Recommended,
    /// 检测到互斥/冲突的组件（保留给未来能力探测；当前不启用 Docker）。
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

// ---------------------------------------------------------------------------
// P2：存储（§4 / ADR-0013）
//
// 高危方法的共同约定：
// * 参数里**必须**内嵌 [`TicketUse`]，Helper 先按参数独立重建计划、独立计算
//   目标与摘要，再校验并消费票据；票据里的 target/digest 只是声明，不作为依据；
// * 设备只接受稳定标识（[`StorageDeviceId`]），Helper 会独立重新扫描并重新
//   做系统盘判定（§4.6 / §21.3）。
// ---------------------------------------------------------------------------

/// 设备稳定标识的种类，与 `StableIdKind::as_str()` 的线上值一致。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageIdKind {
    /// `/dev/disk/by-id/...`（WWN / 序列号 / 厂商型号）。
    ById,
    /// `/dev/disk/by-partuuid/...`。
    PartUuid,
    /// `/dev/disk/by-uuid/...`（文件系统 UUID）。
    Uuid,
}

impl StorageIdKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ById => "by_id",
            Self::PartUuid => "partuuid",
            Self::Uuid => "uuid",
        }
    }

    #[must_use]
    pub fn directory(self) -> &'static str {
        match self {
            Self::ById => "/dev/disk/by-id",
            Self::PartUuid => "/dev/disk/by-partuuid",
            Self::Uuid => "/dev/disk/by-uuid",
        }
    }

    /// 从线上字符串解析；未知值返回 `None`（由调用方转成校验错误）。
    #[must_use]
    pub fn from_arg(value: &str) -> Option<Self> {
        match value.trim() {
            "by_id" => Some(Self::ById),
            "partuuid" => Some(Self::PartUuid),
            "uuid" => Some(Self::Uuid),
            _ => None,
        }
    }
}

/// 设备稳定标识（禁止把 `/dev/sdX` 作为授权目标，§21.3）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StorageDeviceId {
    pub kind: StorageIdKind,
    pub value: String,
}

impl StorageDeviceId {
    #[must_use]
    pub fn new(kind: StorageIdKind, value: impl Into<String>) -> Self {
        Self {
            kind,
            value: value.into(),
        }
    }

    #[must_use]
    pub fn by_id(value: impl Into<String>) -> Self {
        Self::new(StorageIdKind::ById, value)
    }

    /// 稳定标识的绝对路径；`value` 是否合法由调用方（storage / Helper）校验。
    #[must_use]
    pub fn as_path(&self) -> String {
        format!("{}/{}", self.kind.directory(), self.value)
    }

    /// 从完整路径（`/dev/disk/by-id/...`）解析；也接受裸的 by-id 值。
    ///
    /// API 里的 `stable_id` 就是完整路径，Core 用它反推出 (kind, value) 后再进 RPC。
    #[must_use]
    pub fn from_path(value: &str) -> Option<Self> {
        let value = value.trim();
        for (prefix, kind) in [
            ("/dev/disk/by-id/", StorageIdKind::ById),
            ("/dev/disk/by-partuuid/", StorageIdKind::PartUuid),
            ("/dev/disk/by-uuid/", StorageIdKind::Uuid),
        ] {
            if let Some(rest) = value.strip_prefix(prefix) {
                if rest.is_empty() || rest.contains('/') {
                    return None;
                }
                return Some(Self::new(kind, rest));
            }
        }
        // 裸值只在没有 `/` 时按 by-id 处理（CLI 的 `--device ata-...` 写法）；
        // 但 `/dev/sda` 的内核名部分必须拒绝（§21.3：禁止用内核名做授权目标）。
        if value.is_empty()
            || value.contains('/')
            || value.starts_with('/')
            || looks_like_kernel_name(value)
        {
            return None;
        }
        Some(Self::by_id(value))
    }

    /// 基本形态校验：非空、不含 `/` 与空白（防止拼出越界路径或参数注入）。
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        let value = self.value.trim();
        !value.is_empty() && !value.contains('/') && !value.chars().any(char::is_whitespace)
    }
}

/// 第一阶段支持的文件系统（§4.1）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StorageFilesystem {
    Ext4,
    Btrfs,
}

impl StorageFilesystem {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::Btrfs => "btrfs",
        }
    }

    #[must_use]
    pub fn from_arg(value: &str) -> Option<Self> {
        match value.trim() {
            "ext4" => Some(Self::Ext4),
            "btrfs" => Some(Self::Btrfs),
            _ => None,
        }
    }
}

/// `storage_list_devices` 参数。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StorageListDevicesParams {
    /// 是否读取 SMART（默认 `true`；关闭后只返回 sysfs 信息，更快）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_smart: Option<bool>,
}

/// SMART 摘要（对 UI 只暴露少数跨设备有意义的指标）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageSmartInfo {
    /// `passed` / `failed` / `unknown`。
    pub health: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature_celsius: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub power_on_hours: Option<u64>,
    /// 读取失败/不支持时的说明，不放原始 JSON。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl StorageSmartInfo {
    #[must_use]
    pub fn unknown(message: impl Into<String>) -> Self {
        Self {
            health: "unknown".to_owned(),
            temperature_celsius: None,
            power_on_hours: None,
            message: Some(message.into()),
        }
    }
}

/// 一块设备（整盘）的只读视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageDeviceInfo {
    /// 展示用主键：优先稳定标识值，否则内核名。
    pub id: String,
    /// `/dev/sda` 等设备节点（**仅供展示**，不能作为授权目标）。
    pub path: String,
    /// 内核名（`sda` / `nvme0n1`）。
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    pub size_bytes: u64,
    /// `disk` / `virtual` / `loop` / `optical`。
    pub kind: String,
    /// `sata` / `nvme` / `usb` / `virtio` / `scsi` / `mmc` / `unknown`。
    pub transport: String,
    /// 稳定标识的**完整路径**（`/dev/disk/by-id/...`），直接用作授权目标。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stable_id: Option<String>,
    /// `by_id` / `partuuid` / `uuid`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stable_id_kind: Option<String>,
    /// 设备（或它的分区）上现有的文件系统 UUID；导入时用它识别已有布局。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filesystem_uuid: Option<String>,
    pub smart: StorageSmartInfo,
    /// 是否直接承载系统数据（硬锁）。
    pub system_disk: bool,
    /// 是否锁定（系统盘或可能含系统数据）。
    pub locked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_reason: Option<String>,
    pub mounted: bool,
    /// 当前挂载的文件系统类型（未挂载时为空）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filesystem: Option<String>,
    /// 占用者（挂载点或 DM/MD holders），便于解释"为什么不能用"。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_use_by: Option<String>,
    /// 非文件系统签名（LVM2_member / linux_raid_member / crypto_LUKS / zfs_member 等）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub non_filesystem_signature: Option<String>,
}

/// `storage_list_devices` 结果；字段名与 `GET /api/v1/storage/devices` 一致。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageDeviceList {
    pub items: Vec<StorageDeviceInfo>,
}

/// 高危存储操作的执行报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageOperationOutcome {
    /// 与 [`OperationKind::as_str`] 一致。
    pub operation: String,
    pub target: String,
    pub plan_digest: String,
    pub steps: Vec<StorageStepReport>,
    /// 创建/导入后探测到的文件系统 UUID（探测失败为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fs_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// 单步执行结果（已截断，可直接进审计）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageStepReport {
    pub index: usize,
    pub program: String,
    /// 用于审计的命令行（含引号转义，不含密码）。
    pub command: String,
    /// `success` / `failed` / `skipped`。
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tail: Option<String>,
    pub duration_ms: u64,
}

// ---------------------------------------------------------------------------
// 存储计划的授权目标（Core 与 Helper 必须用同一套规则）
//
// 创建/导入池用显示名（`pool/<name>`）；对已登记池的操作使用文件系统 UUID
// （`pool/<fs_uuid>`），改名不会让票据失效；清空设备用稳定路径本身。
// ---------------------------------------------------------------------------

/// 新建/导入计划的目标。
#[must_use]
pub fn storage_pool_target(name: &str) -> String {
    format!("pool/{}", name.trim())
}

/// 已登记存储池操作的授权目标（挂载 / 卸载 / scrub / 销毁 / 删除记录）。
///
/// 使用 ovoNAS 自己的池标识（UUID），与 CLI 的 `reauth <op> <pool-id>` 约定一致；
/// 池改名不会让票据失效，也不会与 `pool/<name>` 形式的创建目标混淆。
#[must_use]
pub fn storage_pool_id_target(pool_id: &str) -> String {
    pool_id.trim().to_owned()
}

/// 池级动作的规范化计划：`{"action": "<op>", "pool_id": "<uuid>"}`。
///
/// 计划里只有"哪个池、做什么"，因为执行参数（挂载点、成员设备）由 Core 从池记录
/// 派生；Helper 仍会独立重扫设备并重新判定。
#[must_use]
pub fn storage_pool_action_plan(pool_id: &str, action: &str) -> serde_json::Value {
    serde_json::json!({ "action": action, "pool_id": pool_id.trim() })
}

/// 销毁文件系统的规范化计划（多带一个 `name`，便于审计与人工核对）。
#[must_use]
pub fn storage_pool_destroy_plan(pool_id: &str, name: &str) -> serde_json::Value {
    serde_json::json!({
        "action": OperationKind::StoragePoolDestroy.as_str(),
        "name": name.trim(),
        "pool_id": pool_id.trim(),
    })
}

/// 磁盘清空的规范化计划；`level` 原样保留（`signatures` / `full-zero` 都是合法输入）。
#[must_use]
pub fn storage_wipe_plan(stable_id: &str, level: &str) -> serde_json::Value {
    serde_json::json!({ "level": level.trim(), "stable_id": stable_id.trim() })
}

/// 池级动作的授权摘要（Core 与 Helper 必须调用同一个函数，避免规则漂移）。
#[must_use]
pub fn storage_pool_action_digest(op: OperationKind, pool_id: &str) -> String {
    operation_digest(
        op,
        &storage_pool_id_target(pool_id),
        &storage_pool_action_plan(pool_id, op.as_str()),
    )
}

/// Btrfs 在线扩容的规范化计划与摘要。
#[must_use]
pub fn storage_btrfs_device_add_plan(pool_id: &str, device: &str) -> serde_json::Value {
    serde_json::json!({
        "action": OperationKind::BtrfsDeviceAdd.as_str(),
        "device": device.trim(),
        "pool_id": pool_id.trim(),
    })
}

#[must_use]
pub fn storage_btrfs_device_add_digest(pool_id: &str, device: &str) -> String {
    operation_digest(
        OperationKind::BtrfsDeviceAdd,
        &storage_pool_id_target(pool_id),
        &storage_btrfs_device_add_plan(pool_id, device),
    )
}

/// 销毁文件系统的授权摘要。
#[must_use]
pub fn storage_pool_destroy_digest(pool_id: &str, name: &str) -> String {
    operation_digest(
        OperationKind::StoragePoolDestroy,
        &storage_pool_id_target(pool_id),
        &storage_pool_destroy_plan(pool_id, name),
    )
}

/// 磁盘清空的授权摘要。
#[must_use]
pub fn storage_wipe_digest(stable_id: &str, level: &str) -> String {
    operation_digest(
        OperationKind::DiskWipe,
        stable_id.trim(),
        &storage_wipe_plan(stable_id, level),
    )
}

/// 整盘分区计划的规范化 JSON（Core 与 Helper 必须使用同一份）。
#[must_use]
pub fn storage_partition_plan(stable_id: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "partition_disk",
        "device": stable_id.trim(),
    })
}

/// 整盘分区的授权目标（稳定设备标识）。
#[must_use]
pub fn storage_partition_target(stable_id: &str) -> String {
    stable_id.trim().to_owned()
}

/// 整盘分区的授权摘要。
#[must_use]
pub fn storage_partition_digest(stable_id: &str) -> String {
    operation_digest(
        OperationKind::StorageDiskPartition,
        &storage_partition_target(stable_id),
        &storage_partition_plan(stable_id),
    )
}

// ---------------------------------------------------------------------------
// 存储 RPC 参数
// ---------------------------------------------------------------------------

/// 创建设备池：`storage_create_pool`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageCreatePoolParams {
    #[serde(flatten)]
    pub ticket: TicketUse,
    pub name: String,
    pub filesystem: StorageFilesystem,
    #[serde(default)]
    pub devices: Vec<StorageDeviceId>,
    pub mount_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_profile: Option<String>,
    /// 新建文件系统根目录属主（来自任务发起用户的宿主映射）；不参与授权摘要。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_gid: Option<u32>,
}

/// 显式导入已有文件系统：`storage_import_pool`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageImportPoolParams {
    #[serde(flatten)]
    pub ticket: TicketUse,
    pub name: String,
    pub filesystem: StorageFilesystem,
    /// 已有文件系统的 UUID（导入后的稳定标识）。
    pub fs_uuid: String,
    #[serde(default)]
    pub devices: Vec<StorageDeviceId>,
    pub mount_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_profile: Option<String>,
    /// 导入后池根目录属主；不参与授权摘要。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_gid: Option<u32>,
}

/// 挂载已登记的存储池：`storage_mount`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageMountParams {
    #[serde(flatten)]
    pub ticket: TicketUse,
    /// ovoNAS 的池标识；授权目标与摘要都绑在它上面（与 CLI 约定一致）。
    pub pool_id: String,
    pub filesystem: StorageFilesystem,
    pub fs_uuid: String,
    pub mount_path: String,
    #[serde(default)]
    pub devices: Vec<StorageDeviceId>,
}

/// 卸载：`storage_unmount`（不销毁文件系统、不删除记录）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageUnmountParams {
    #[serde(flatten)]
    pub ticket: TicketUse,
    pub pool_id: String,
    pub pool_name: String,
    pub fs_uuid: String,
    pub mount_path: String,
}

/// 成员盘离线时的内部自动卸载（Core 监控触发，不需要用户票据）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageAutoUnmountParams {
    pub pool_id: String,
    pub pool_name: String,
    /// `ext4` / `btrfs`，成员盘消失导致 UUID 无法解析时用于校验挂载类型。
    pub filesystem: String,
    pub fs_uuid: String,
    pub mount_path: String,
}

/// Core 启动时自动挂载上次处于在线状态的存储池（内部 RPC，不需要用户票据）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageAutoMountParams {
    pub pool_id: String,
    pub pool_name: String,
    pub filesystem: StorageFilesystem,
    pub fs_uuid: String,
    pub mount_path: String,
    #[serde(default)]
    pub devices: Vec<StorageDeviceId>,
}

/// Btrfs scrub：`storage_scrub`（票据类型复用 `storage.filesystem.check`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageScrubParams {
    #[serde(flatten)]
    pub ticket: TicketUse,
    pub pool_id: String,
    pub fs_uuid: String,
    pub mount_path: String,
}

/// Btrfs 在线扩容：向已挂载的多设备 Btrfs 文件系统添加一块新设备。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageBtrfsDeviceAddParams {
    #[serde(flatten)]
    pub ticket: TicketUse,
    pub pool_id: String,
    pub pool_name: String,
    pub fs_uuid: String,
    pub mount_path: String,
    pub device: StorageDeviceId,
    /// 现有成员，用于 Helper 独立校验新设备不是已有成员。
    #[serde(default)]
    pub existing_devices: Vec<StorageDeviceId>,
}

/// 销毁文件系统：`storage_destroy_pool`（不等于删除管理记录）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageDestroyPoolParams {
    #[serde(flatten)]
    pub ticket: TicketUse,
    /// ovoNAS 的池标识（必须与 Core 记录一致，进入计划摘要）。
    pub pool_id: String,
    pub name: String,
    pub filesystem: StorageFilesystem,
    pub fs_uuid: String,
    #[serde(default)]
    pub devices: Vec<StorageDeviceId>,
    pub mount_path: String,
}

/// 磁盘清空：`storage_wipe_device`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageWipeDeviceParams {
    #[serde(flatten)]
    pub ticket: TicketUse,
    pub device: StorageDeviceId,
    /// `signatures` / `full_zero`（`full-zero` 也接受；原样进入摘要）。
    pub level: String,
}

/// 整盘分区：`storage_disk_partition`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoragePartitionDiskParams {
    #[serde(flatten)]
    pub ticket: TicketUse,
    pub device: StorageDeviceId,
}

// ---------------------------------------------------------------------------
// P3 文件访问（ADR-0003 / ADR-0011）
//
// 所有路径都是**相对存储池挂载点**的逻辑路径；Helper 重新校验挂载点、
// 逐级 `openat(O_NOFOLLOW)` 并检查越界。Core 永远不直接访问用户数据。
// ---------------------------------------------------------------------------

/// 单个文件传输分块上限。帧上限 1 MiB，base64 后仍需留出 JSON 余量。
pub const FILE_CHUNK_MAX: u32 = 512 * 1024;

/// 以谁的身份执行文件操作。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIdentity {
    /// ovoNAS 用户 id；Helper 以它查自己的映射表，而不是相信下面的 uid/gid。
    #[serde(default)]
    pub user_id: i64,
    pub uid: u32,
    pub gid: u32,
    /// 附加组（用于组权限判断）。
    #[serde(default)]
    pub groups: Vec<u32>,
    /// 仅用于审计，不参与权限判断，也不进入操作摘要。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// 用户稳定 UUID：Helper 自动把该用户的所有文件操作限制在 `<pool>/<uuid>/...`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_uuid: Option<String>,
}

/// 目录条目。`kind` 固定为 `file` / `directory` / `symlink` / `other`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub name: String,
    pub kind: String,
    pub size_bytes: u64,
    pub modified_at: DateTime<Utc>,
    /// `drwxr-xr-x` 形式。
    pub permissions: String,
    /// 原始 mode（含文件类型位）。
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// `(inode,size,mtime_ns)` 派生的弱校验值，用于覆盖冲突检测。
    pub etag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileListParams {
    pub pool_id: String,
    pub mount_path: String,
    /// 相对路径；空字符串表示池根。
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub offset: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(flatten)]
    pub identity: FileIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileListResult {
    pub pool_id: String,
    pub path: String,
    pub entries: Vec<FileEntry>,
    pub total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<u32>,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStatParams {
    pub pool_id: String,
    pub mount_path: String,
    pub path: String,
    #[serde(flatten)]
    pub identity: FileIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMkdirParams {
    pub pool_id: String,
    pub mount_path: String,
    /// 父目录（相对路径，空字符串表示池根）。
    pub parent: String,
    /// 新目录名（单层，不能包含 `/`）。
    pub name: String,
    #[serde(flatten)]
    pub identity: FileIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDeleteParams {
    #[serde(flatten)]
    pub ticket: TicketUse,
    pub pool_id: String,
    pub mount_path: String,
    pub path: String,
    #[serde(flatten)]
    pub identity: FileIdentity,
}

/// 移到回收站（不带票据；供 WebDAV/FTP 已认证会话使用）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTrashParams {
    pub pool_id: String,
    pub mount_path: String,
    pub path: String,
    #[serde(flatten)]
    pub identity: FileIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDeleteResult {
    pub original_path: String,
    /// 回收站内的相对路径（` .ovonas-trash/<uid>/<timestamp>-<name>` ）。
    pub trashed_to: String,
}

/// 回收站条目（只暴露安全展示字段，不包含内部文件句柄或宿主路径）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrashItem {
    pub trashed_name: String,
    pub original_path: String,
    pub trashed_to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<String>,
    pub size_bytes: u64,
    pub kind: String,
    pub mode: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTrashListResult {
    pub items: Vec<TrashItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTrashListParams {
    pub pool_id: String,
    pub mount_path: String,
    #[serde(flatten)]
    pub identity: FileIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTrashRestoreParams {
    pub pool_id: String,
    pub mount_path: String,
    pub trashed_name: String,
    #[serde(flatten)]
    pub identity: FileIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTrashPurgeParams {
    #[serde(flatten)]
    pub ticket: TicketUse,
    pub pool_id: String,
    pub mount_path: String,
    pub trashed_name: String,
    #[serde(flatten)]
    pub identity: FileIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTrashEmptyParams {
    #[serde(flatten)]
    pub ticket: TicketUse,
    pub pool_id: String,
    pub mount_path: String,
    #[serde(flatten)]
    pub identity: FileIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilePurgeParams {
    #[serde(flatten)]
    pub ticket: TicketUse,
    pub pool_id: String,
    pub mount_path: String,
    pub path: String,
    #[serde(flatten)]
    pub identity: FileIdentity,
}

/// 回收站/永久删除的票据目标与摘要助手。
#[must_use]
pub fn file_trash_purge_target(pool_id: &str, trashed_name: &str) -> String {
    format!("{pool_id}:trash:{trashed_name}")
}

#[must_use]
pub fn file_trash_purge_plan(pool_id: &str, trashed_name: &str) -> serde_json::Value {
    serde_json::json!({ "pool": pool_id, "trashed_name": trashed_name })
}

#[must_use]
pub fn file_trash_purge_digest(pool_id: &str, trashed_name: &str) -> String {
    operation_digest(
        OperationKind::FilePurge,
        &file_trash_purge_target(pool_id, trashed_name),
        &file_trash_purge_plan(pool_id, trashed_name),
    )
}

#[must_use]
pub fn file_trash_empty_target(pool_id: &str) -> String {
    format!("{pool_id}:trash")
}

#[must_use]
pub fn file_trash_empty_plan(pool_id: &str) -> serde_json::Value {
    serde_json::json!({ "pool": pool_id })
}

#[must_use]
pub fn file_trash_empty_digest(pool_id: &str) -> String {
    operation_digest(
        OperationKind::FilePurge,
        &file_trash_empty_target(pool_id),
        &file_trash_empty_plan(pool_id),
    )
}

/// 直接永久删除文件/目录的票据摘要（Shift+Delete）。
#[must_use]
pub fn file_purge_target(pool_id: &str, path: &str) -> String {
    file_target(pool_id, path)
}

#[must_use]
pub fn file_purge_plan(pool_id: &str, path: &str) -> serde_json::Value {
    file_delete_plan(pool_id, path)
}

#[must_use]
pub fn file_purge_digest(pool_id: &str, path: &str) -> String {
    operation_digest(
        OperationKind::FilePurge,
        &file_purge_target(pool_id, path),
        &file_purge_plan(pool_id, path),
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilePurgeBatchItem {
    pub pool_id: String,
    pub mount_path: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilePurgeBatchParams {
    #[serde(flatten)]
    pub ticket: TicketUse,
    pub items: Vec<FilePurgeBatchItem>,
    #[serde(flatten)]
    pub identity: FileIdentity,
}

#[must_use]
pub fn file_purge_batch_target() -> String {
    "batch:file.purge".to_owned()
}

#[must_use]
pub fn file_purge_batch_plan(pairs: &[(String, String)]) -> serde_json::Value {
    let mut sorted = pairs.to_vec();
    sorted.sort();
    let items: Vec<serde_json::Value> = sorted
        .into_iter()
        .map(|(pool, path)| serde_json::json!({ "pool": pool, "path": path }))
        .collect();
    serde_json::json!({ "items": items })
}

#[must_use]
pub fn file_purge_batch_digest(pairs: &[(String, String)]) -> String {
    operation_digest(
        OperationKind::FilePurge,
        &file_purge_batch_target(),
        &file_purge_batch_plan(pairs),
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileWriteOpenParams {
    pub pool_id: String,
    pub mount_path: String,
    pub path: String,
    #[serde(default)]
    pub overwrite: bool,
    /// 新文件权限；默认 0o644。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    #[serde(flatten)]
    pub identity: FileIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileWriteOpenResult {
    pub session_id: String,
    pub max_chunk: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileWriteChunkParams {
    pub session_id: String,
    /// 发起该会话的 ovoNAS 用户 id；会话分块/关闭必须与打开者一致。
    #[serde(default)]
    pub user_id: i64,
    pub offset: u64,
    /// base64 编码的文件内容。
    pub data: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileWriteChunkResult {
    /// 本块实际写入字节数。
    pub written: u64,
    /// 会话累计写入字节数。
    pub total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileWriteCloseParams {
    pub session_id: String,
    /// 发起该会话的 ovoNAS 用户 id；会话分块/关闭必须与打开者一致。
    #[serde(default)]
    pub user_id: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileWriteAbortParams {
    pub session_id: String,
    /// 发起该会话的 ovoNAS 用户 id；会话分块/关闭必须与打开者一致。
    #[serde(default)]
    pub user_id: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReadOpenParams {
    pub pool_id: String,
    pub mount_path: String,
    pub path: String,
    #[serde(flatten)]
    pub identity: FileIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReadOpenResult {
    pub session_id: String,
    pub size: u64,
    pub etag: String,
    pub max_chunk: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReadChunkParams {
    pub session_id: String,
    /// 发起该会话的 ovoNAS 用户 id；会话分块/关闭必须与打开者一致。
    #[serde(default)]
    pub user_id: i64,
    pub offset: u64,
    pub len: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReadChunkResult {
    pub data: String,
    pub eof: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReadCloseParams {
    pub session_id: String,
    /// 发起该会话的 ovoNAS 用户 id；会话分块/关闭必须与打开者一致。
    #[serde(default)]
    pub user_id: i64,
}

/// 重命名/移动（同一存储池内）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRenameParams {
    pub pool_id: String,
    pub mount_path: String,
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(flatten)]
    pub identity: FileIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRenameResult {
    pub entry: FileEntry,
}

/// 文件类 RPC 的结果集合（避免在 [`RpcResult`] 里堆 11 个同形变体）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum FileOperationResult {
    Listing(FileListResult),
    Entry(FileEntry),
    Delete(FileDeleteResult),
    TrashListing(FileTrashListResult),
    Restored(FileRenameResult),
    Purged,
    TrashEmptied { count: u64 },
    WriteOpen(FileWriteOpenResult),
    WriteChunk(FileWriteChunkResult),
    WriteClose(FileEntry),
    Aborted,
    ReadOpen(FileReadOpenResult),
    ReadChunk(FileReadChunkResult),
    Closed,
    Renamed(FileRenameResult),
}

/// 删除操作的授权目标：`<pool_id>:<path>`（与 CLI/Web 保持一致）。
#[must_use]
pub fn file_target(pool_id: &str, path: &str) -> String {
    format!("{pool_id}:{path}")
}

/// 删除操作的规范化计划。
#[must_use]
pub fn file_delete_plan(pool_id: &str, path: &str) -> serde_json::Value {
    serde_json::json!({ "pool": pool_id, "path": path })
}

/// 删除操作的摘要（Helper 会独立重算并比对）。
#[must_use]
pub fn file_delete_digest(pool_id: &str, path: &str) -> String {
    operation_digest(
        OperationKind::FileDelete,
        &file_target(pool_id, path),
        &file_delete_plan(pool_id, path),
    )
}

/// base64 编码（文件分块传输）。
#[must_use]
pub fn encode_file_chunk(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// base64 解码；错误统一映射为校验错误，不回显底层细节。
pub fn decode_file_chunk(text: &str) -> Result<Vec<u8>, Problem> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|_| Problem::new(codes::VALIDATION, "文件分块不是合法的 base64"))
}

/// 是否是内核设备名（`sda` / `sdb1` / `nvme0n1` / `dm-0` / `loop0`）。
///
/// 只用于拒绝裸值；带 `/dev/disk/by-*` 前缀的稳定路径不受影响。
fn looks_like_kernel_name(value: &str) -> bool {
    // `nvme0n1` / `mmcblk0` 是内核名；`nvme-<型号>` / `mmc-<型号>` 是 by-id 链接名。
    if let Some(rest) = value.strip_prefix("nvme") {
        return rest.starts_with(|ch: char| ch.is_ascii_digit());
    }
    if let Some(rest) = value.strip_prefix("mmcblk") {
        return rest.chars().all(|ch| ch.is_ascii_digit());
    }
    if value.starts_with("dm-") || value.starts_with("loop") {
        return true;
    }
    for prefix in ["sd", "hd", "vd", "xvd"] {
        if let Some(rest) = value.strip_prefix(prefix) {
            return !rest.is_empty() && rest.chars().all(|ch| ch.is_ascii_alphanumeric());
        }
    }
    false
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

/// 容器 ID 必须是完整的 64 位小写十六进制（Podman 容器 ID）。
#[must_use]
pub fn is_valid_container_id(container_id: &str) -> bool {
    container_id.len() == 64
        && container_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// 容器生命周期票据的规范目标。
#[must_use]
pub fn container_action_target(container_id: &str) -> String {
    container_id.to_owned()
}

/// 容器生命周期票据的规范计划（前端与 Helper 必须一致）。
#[must_use]
pub fn container_action_plan(action: ContainerAction, container_id: &str) -> serde_json::Value {
    serde_json::json!({
        "action": action.as_str(),
        "container_id": container_id,
    })
}

/// 容器生命周期操作摘要。
#[must_use]
pub fn container_action_digest(action: ContainerAction, container_id: &str) -> String {
    operation_digest(
        action.operation_kind(),
        &container_action_target(container_id),
        &container_action_plan(action, container_id),
    )
}

/// 容器/镜像对象 ID 必须是完整的 64 位小写十六进制。
#[must_use]
pub fn is_valid_image_id(image_id: &str) -> bool {
    is_valid_container_id(image_id)
}

/// 删除镜像的规范目标与摘要（前端与 Helper 使用同一规则）。
#[must_use]
pub fn image_remove_target(image_id: &str) -> String {
    image_id.to_owned()
}

#[must_use]
pub fn image_remove_plan(image_id: &str) -> serde_json::Value {
    serde_json::json!({ "action": "remove", "image_id": image_id })
}

#[must_use]
pub fn image_remove_digest(image_id: &str) -> String {
    operation_digest(
        OperationKind::ImageRemove,
        &image_remove_target(image_id),
        &image_remove_plan(image_id),
    )
}

/// 创建容器的规范化计划/摘要；前端与 Helper 必须使用同一字段名与顺序。
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn container_create_plan(
    name: &str,
    image: &str,
    ports: &[String],
    env: &[String],
    volumes: &[String],
    command: &[String],
    restart: &str,
    autostart: bool,
) -> serde_json::Value {
    serde_json::json!({
        "action": "create",
        "autostart": autostart,
        "command": command,
        "env": env,
        "image": image,
        "name": name,
        "ports": ports,
        "restart": restart,
        "volumes": volumes,
    })
}

#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn container_create_digest(
    name: &str,
    image: &str,
    ports: &[String],
    env: &[String],
    volumes: &[String],
    command: &[String],
    restart: &str,
    autostart: bool,
) -> String {
    operation_digest(
        OperationKind::ContainerCreate,
        name,
        &container_create_plan(
            name, image, ports, env, volumes, command, restart, autostart,
        ),
    )
}

#[must_use]
pub fn image_pull_digest(image: &str) -> String {
    operation_digest(
        OperationKind::ImagePull,
        image,
        &serde_json::json!({ "action": "pull", "image": image }),
    )
}

/// Compose 操作的规范化计划（Core、Helper 与前端必须一致）。
///
/// `up` 会写入/部署 Compose 内容，因此计划必须绑定 Compose 原文的 SHA-256；
/// 其它动作只操作已有项目，绑定动作与项目名即可。`compose_sha256` 为空字符串
/// 表示沿用已有 compose.yaml（不提交新内容）。
#[must_use]
pub fn compose_action_plan(
    action: ComposeAction,
    project: &str,
    compose_sha256: Option<&str>,
) -> serde_json::Value {
    match action {
        ComposeAction::Up => serde_json::json!({
            "action": action.as_str(),
            "project": project,
            "compose_sha256": compose_sha256.unwrap_or(""),
        }),
        _ => serde_json::json!({ "action": action.as_str(), "project": project }),
    }
}

/// Compose 操作票据摘要：`up` 绑定 Compose 内容 SHA-256，其它动作绑定动作+项目。
#[must_use]
pub fn compose_action_digest(
    action: ComposeAction,
    project: &str,
    compose: Option<&str>,
) -> String {
    let compose_sha256 = compose.map(crate::app::sha256_hex);
    operation_digest(
        OperationKind::ComposeManage,
        project,
        &compose_action_plan(action, project, compose_sha256.as_deref()),
    )
}

/// 网络系统配置票据的规范目标。
pub const NETWORK_CONFIG_TARGET: &str = "system-network";

/// 网络配置票据摘要：绑定完整配置对象，防止授权 A 执行 B。
#[must_use]
pub fn network_config_digest(config: &NetworkConfig) -> String {
    let plan = serde_json::to_value(config).unwrap_or(serde_json::Value::Null);
    operation_digest(OperationKind::NetworkManage, NETWORK_CONFIG_TARGET, &plan)
}

/// 网络确认票据摘要：绑定待确认的 `change_id`，防止确认另一个变更。
#[must_use]
pub fn network_confirm_digest(change_id: &str) -> String {
    operation_digest(
        OperationKind::NetworkConfirm,
        NETWORK_CONFIG_TARGET,
        &serde_json::json!({ "change_id": change_id }),
    )
}

/// 网络回滚票据摘要：绑定 `change_id`（`None` 序列化为 `null`，表示回滚当前唯一待确认变更）。
#[must_use]
pub fn network_rollback_digest(change_id: Option<&str>) -> String {
    operation_digest(
        OperationKind::NetworkRollback,
        NETWORK_CONFIG_TARGET,
        &serde_json::json!({ "change_id": change_id }),
    )
}

pub fn network_action_digest(action: NetworkAction, name: &str) -> String {
    operation_digest(
        OperationKind::NetworkManage,
        name,
        &serde_json::json!({ "action": action.as_str(), "name": name }),
    )
}

/// 运行时偏好设置摘要：`section` 为 `mirrors` / `proxy` / `service`。
#[must_use]
pub fn runtime_settings_digest(section: &str) -> String {
    operation_digest(
        OperationKind::RuntimeSettings,
        "runtime/preferences",
        &serde_json::json!({ "action": section }),
    )
}

/// 运行时存储位置切换摘要（绑定目标存储池 ID，防止换池重放）。
#[must_use]
pub fn runtime_storage_digest(pool_id: Option<&str>) -> String {
    operation_digest(
        OperationKind::RuntimeSettings,
        "runtime/preferences",
        &serde_json::json!({ "action": "storage", "pool_id": pool_id }),
    )
}

/// 清空审计日志的票据目标、计划与摘要。
#[must_use]
pub fn audit_clear_target() -> String {
    "audit/events".to_owned()
}

#[must_use]
pub fn audit_clear_plan() -> serde_json::Value {
    serde_json::json!({ "action": OperationKind::AuditClear.as_str() })
}

#[must_use]
pub fn audit_clear_digest() -> String {
    operation_digest(
        OperationKind::AuditClear,
        &audit_clear_target(),
        &audit_clear_plan(),
    )
}

/// 审计归档的票据目标、计划与摘要。
#[must_use]
pub fn audit_archive_target() -> String {
    "audit/archive".to_owned()
}

#[must_use]
pub fn audit_archive_policy_digest() -> String {
    operation_digest(
        OperationKind::AuditArchive,
        &audit_archive_target(),
        &serde_json::json!({ "action": "audit.archive.policy" }),
    )
}

#[must_use]
pub fn audit_archive_run_digest() -> String {
    operation_digest(
        OperationKind::AuditArchive,
        &audit_archive_target(),
        &serde_json::json!({ "action": "audit.archive.run" }),
    )
}

/// 用户生命周期票据的稳定目标标识（与用户名解耦，避免改名/预分配后票据指向不一致）。
#[must_use]
pub fn user_target(user_id: i64) -> String {
    format!("user:{user_id}")
}

/// 解析用户生命周期票据的规范目标 `user:<id>`（仅接受正整数、无前导零/符号）。
#[must_use]
pub fn parse_user_target(target: &str) -> Option<i64> {
    let raw = target.strip_prefix("user:")?;
    let id: i64 = raw.parse().ok()?;
    (id > 0 && target == format!("user:{id}")).then_some(id)
}

/// 删除用户票据的稳定目标标识（与用户名解耦，避免改名后票据仍然可用）。
#[must_use]
pub fn user_delete_target(user_id: i64) -> String {
    user_target(user_id)
}

/// 创建用户父票据摘要：绑定 user_id、用户名、UID/GID 与角色，目标 `user:<id>`。
///
/// 前端 `UsersPage` 在 `user.create` 重新认证时必须使用相同计划
/// `{ user_id, username, uid, gid, role }` 与目标 `user:<id>` 计算摘要。
#[must_use]
pub fn user_create_digest(user_id: i64, username: &str, uid: u32, gid: u32, role: Role) -> String {
    operation_digest(
        OperationKind::UserCreate,
        &user_target(user_id),
        &serde_json::json!({
            "user_id": user_id,
            "username": username,
            "uid": uid,
            "gid": gid,
            "role": role.as_str(),
        }),
    )
}

/// 更新用户父票据摘要：目标 `user:<id>`，计划 `{ username, uid, gid, role }`。
///
/// 与前端 `userIdentityPlan(username, uid, gid, role)` 的目标 `user:<id>` 一致。
#[must_use]
pub fn user_update_digest(user_id: i64, username: &str, uid: u32, gid: u32, role: Role) -> String {
    operation_digest(
        OperationKind::UserUpdate,
        &user_target(user_id),
        &serde_json::json!({
            "username": username,
            "uid": uid,
            "gid": gid,
            "role": role.as_str(),
        }),
    )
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

/// 用户身份映射票据的规范化摘要（旧映射无角色时的兼容路径）：绑定 user_id、用户名、宿主机 UID 与 GID。
#[must_use]
pub fn user_identity_digest(
    op: OperationKind,
    user_id: i64,
    username: &str,
    uid: u32,
    gid: u32,
) -> String {
    operation_digest(
        op,
        &user_target(user_id),
        &serde_json::json!({
            "username": username,
            "uid": uid,
            "gid": gid,
        }),
    )
}

/// `identity_put` 子票据摘要：绑定 user_id、用户名、UID/GID 与角色，
/// 防止拿其他用户的更新票据写入任意 user_id 映射。
#[must_use]
pub fn user_identity_entry_digest(
    op: OperationKind,
    user_id: i64,
    username: &str,
    uid: u32,
    gid: u32,
    role: Role,
) -> String {
    operation_digest(
        op,
        &user_target(user_id),
        &serde_json::json!({
            "user_id": user_id,
            "username": username,
            "uid": uid,
            "gid": gid,
            "role": role.as_str(),
        }),
    )
}

/// 新密码摘要（带域分隔的 SHA-256）：不存明文，只用于把票据绑定到待设密码。
#[must_use]
pub fn password_digest(password: &str) -> String {
    use sha2::{Digest as _, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"ovonas.password.v1\x1f");
    hasher.update(password.as_bytes());
    to_hex(&hasher.finalize())
}

fn password_plan(user_id: i64, username: &str, uid: u32, password_hash: &str) -> serde_json::Value {
    serde_json::json!({
        "user_id": user_id,
        "username": username,
        "uid": uid,
        "password_sha256": password_hash,
    })
}

/// 修改宿主 Linux 密码票据的规范化摘要（目标为 `user:<id>`）。
#[must_use]
pub fn user_password_digest(user_id: i64, username: &str, uid: u32, password_hash: &str) -> String {
    operation_digest(
        OperationKind::UserSetPassword,
        &user_target(user_id),
        &password_plan(user_id, username, uid, password_hash),
    )
}

/// 修改 Samba 密码票据的规范化摘要（目标为 `user:<id>`）。
#[must_use]
pub fn smb_password_digest(user_id: i64, username: &str, uid: u32, password_hash: &str) -> String {
    operation_digest(
        OperationKind::SmbSetPassword,
        &user_target(user_id),
        &password_plan(user_id, username, uid, password_hash),
    )
}

/// 创建宿主 Linux 账号票据的规范化摘要（绑定 user_id、用户名、UID/GID 与角色，目标 `user:<id>`）。
#[must_use]
pub fn linux_user_ensure_digest(
    user_id: i64,
    username: &str,
    uid: u32,
    gid: u32,
    role: Role,
) -> String {
    operation_digest(
        OperationKind::LinuxUserEnsure,
        &user_target(user_id),
        &serde_json::json!({
            "user_id": user_id,
            "username": username,
            "uid": uid,
            "gid": gid,
            "role": role.as_str(),
        }),
    )
}

/// 同步宿主 Linux 账号票据的规范化摘要：绑定 user_id 与旧/新身份（目标 `user:<id>`）。
#[must_use]
pub fn linux_user_sync_digest(
    user_id: i64,
    old_username: &str,
    old_uid: u32,
    old_gid: u32,
    new_username: &str,
    new_uid: u32,
    new_gid: u32,
) -> String {
    operation_digest(
        OperationKind::LinuxUserSync,
        &user_target(user_id),
        &serde_json::json!({
            "user_id": user_id,
            "old_username": old_username,
            "old_uid": old_uid,
            "old_gid": old_gid,
            "new_username": new_username,
            "new_uid": new_uid,
            "new_gid": new_gid,
        }),
    )
}

/// 删除宿主 Linux 账号票据的规范化摘要（目标 `user:<id>`）。
#[must_use]
pub fn linux_user_delete_digest(user_id: i64, username: &str, uid: u32, gid: u32) -> String {
    operation_digest(
        OperationKind::LinuxUserDelete,
        &user_target(user_id),
        &serde_json::json!({
            "user_id": user_id,
            "username": username,
            "uid": uid,
            "gid": gid,
        }),
    )
}

/// 删除身份映射票据的规范化摘要（目标 `user:<id>`）。
#[must_use]
pub fn identity_remove_digest(user_id: i64, username: &str) -> String {
    operation_digest(
        OperationKind::IdentityRemove,
        &user_target(user_id),
        &serde_json::json!({ "user_id": user_id, "username": username }),
    )
}

/// Samba 共享配置应用的规范目标。
pub const SMB_APPLY_TARGET: &str = "smb";

/// Samba 共享配置应用的规范化计划（`shares` 按名称排序；与前端 `smbApplyPlan` 一致）。
#[must_use]
pub fn smb_apply_plan(enabled: bool, shares: &[SmbShareSpec]) -> serde_json::Value {
    let mut sorted: Vec<&SmbShareSpec> = shares.iter().collect();
    sorted.sort_by(|left, right| left.name.cmp(&right.name));
    let items: Vec<serde_json::Value> = sorted
        .into_iter()
        .map(|share| {
            serde_json::json!({
                "name": share.name,
                "path": share.path,
                "read_only": share.read_only,
                "comment": share.comment,
            })
        })
        .collect();
    serde_json::json!({ "enabled": enabled, "shares": items })
}

/// Samba 共享配置应用的授权摘要。
#[must_use]
pub fn smb_apply_digest(enabled: bool, shares: &[SmbShareSpec]) -> String {
    operation_digest(
        OperationKind::SmbApply,
        SMB_APPLY_TARGET,
        &smb_apply_plan(enabled, shares),
    )
}

/// 配置写回的规范目标。
pub const CONFIG_PATCH_TARGET: &str = "config";

/// 配置写回票据的规范化摘要：绑定完整 patch 对象。
#[must_use]
pub fn config_patch_digest(patch: &serde_json::Value) -> String {
    operation_digest(OperationKind::ConfigPatch, CONFIG_PATCH_TARGET, patch)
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

    #[test]
    fn network_confirm_and_rollback_digests_match_frontend_vectors() {
        let change_id = "11111111-2222-3333-4444-555555555555";
        // 与 web/src/lib/digest.ts（canonicalJson + operationDigest）独立计算结果一致：
        // network.confirm | system-network | {"change_id":"..."}
        assert_eq!(
            network_confirm_digest(change_id),
            "14750550406e4357345f5b767688533efa2772576ea19dc10927cb60790b06ac"
        );
        // network.rollback | system-network | {"change_id":"..."}
        assert_eq!(
            network_rollback_digest(Some(change_id)),
            "aa645086df58a56c237771541513df2d7830f5ec9a2807c026e2f5095d00b28a"
        );
        // network.rollback | system-network | {"change_id":null}
        assert_eq!(
            network_rollback_digest(None),
            "e7d8669c609a8c4007c923943348fb639ae6f222fd24105ac2d706d0318d2714"
        );
        assert_eq!(
            canonical_json(&serde_json::json!({ "change_id": Option::<&str>::None })),
            r#"{"change_id":null}"#
        );
        assert_eq!(
            network_rollback_digest(None),
            operation_digest(
                OperationKind::NetworkRollback,
                NETWORK_CONFIG_TARGET,
                &serde_json::json!({ "change_id": null }),
            )
        );
        assert_eq!(
            network_confirm_digest(change_id),
            operation_digest(
                OperationKind::NetworkConfirm,
                NETWORK_CONFIG_TARGET,
                &serde_json::json!({ "change_id": change_id }),
            )
        );
        assert_ne!(
            network_confirm_digest(change_id),
            network_rollback_digest(Some(change_id))
        );
        assert_ne!(
            network_confirm_digest(change_id),
            network_confirm_digest("22222222-2222-3333-4444-555555555555")
        );
        assert_ne!(
            network_rollback_digest(Some(change_id)),
            network_rollback_digest(None)
        );
    }

    #[test]
    fn network_confirm_and_rollback_operations_round_trip() {
        assert_eq!(OperationKind::NetworkConfirm.as_str(), "network.confirm");
        assert_eq!(OperationKind::NetworkRollback.as_str(), "network.rollback");
        assert_eq!(
            serde_json::to_string(&OperationKind::NetworkConfirm).expect("json"),
            r#""network_confirm""#
        );
        assert_eq!(
            serde_json::to_string(&OperationKind::NetworkRollback).expect("json"),
            r#""network_rollback""#
        );
        let parsed: OperationKind = serde_json::from_str(r#""network_confirm""#).expect("parse");
        assert_eq!(parsed, OperationKind::NetworkConfirm);
        let parsed: OperationKind = serde_json::from_str(r#""network_rollback""#).expect("parse");
        assert_eq!(parsed, OperationKind::NetworkRollback);

        let context = TicketUse {
            token: TicketToken::new("token"),
            op: OperationKind::NetworkConfirm,
            target: NETWORK_CONFIG_TARGET.to_owned(),
            operation_digest: "digest".to_owned(),
        };
        let confirm = Request::new(RpcRequest::NetworkConfirm(NetworkConfirmParams {
            change_id: "11111111-2222-3333-4444-555555555555".to_owned(),
            ticket: context.clone(),
        }));
        let usage = confirm.body.ticket_use().expect("confirm 必须携带票据");
        assert_eq!(usage.op, OperationKind::NetworkConfirm);
        let bytes = serde_json::to_vec(&confirm).expect("serialize");
        let decoded = Request::decode(&bytes).expect("decode");
        assert_eq!(decoded.body.method(), "network_confirm");
        assert_eq!(decoded.body.ticket_use(), Some(context.clone()));

        let rollback = Request::new(RpcRequest::NetworkRollback(NetworkRollbackParams {
            change_id: None,
            ticket: context.clone(),
        }));
        assert_eq!(rollback.body.ticket_use(), Some(context.clone()));
        let bytes = serde_json::to_vec(&rollback).expect("serialize");
        let decoded = Request::decode(&bytes).expect("decode");
        assert_eq!(decoded.body.method(), "network_rollback");
        assert_eq!(decoded.body.ticket_use(), Some(context));

        // ticket 是必填字段：缺失时反序列化必须失败。
        let missing = serde_json::json!({
            "method": "network_confirm",
            "params": { "change_id": "11111111-2222-3333-4444-555555555555" }
        });
        assert!(serde_json::from_value::<RpcRequest>(missing).is_err());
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
                mtu: Some(1500),
                speed_mbps: Some(1000),
                duplex: Some("full".to_owned()),
                oper_state: "up".to_owned(),
                carrier: Some(true),
            }],
            default_gateway: Some("192.168.1.1".to_owned()),
            gateway_interface: Some("eth0".to_owned()),
            dns_servers: vec!["1.1.1.1".to_owned()],
            search_domains: vec!["lan".to_owned()],
            gateways: vec![NetworkGateway {
                interface: "eth0".to_owned(),
                family: "ipv4".to_owned(),
                gateway: "192.168.1.1".to_owned(),
                metric: 100,
            }],
            dns_over_tls: false,
            dns_encryption: "none".to_owned(),
            performance_mode: "balanced".to_owned(),
            config: NetworkConfig::default(),
            pending_change: None,
        };

        let request = Request::new(RpcRequest::GetNetworkInfo(GetNetworkInfoParams {}));
        let decoded =
            Request::decode(&serde_json::to_vec(&request).expect("serialize")).expect("decode");
        assert_eq!(decoded.body.method(), "get_network_info");

        let response = Response::ok(request.id(), RpcResult::NetworkInfo(Box::new(info.clone())));
        let round_trip: Response =
            serde_json::from_slice(&serde_json::to_vec(&response).expect("serialize"))
                .expect("decode");
        match round_trip.result {
            RpcResult::NetworkInfo(value) => assert_eq!(*value, info),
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
        for method in [
            "runtime_compose_action",
            "app_install",
            "app_update",
            "app_uninstall",
            "file_purge",
            "ticket_delegate",
            "config_patch",
            "smb_apply",
        ] {
            assert!(KNOWN_METHODS.contains(&method), "缺少白名单方法 {method}");
        }
        assert_eq!(KNOWN_METHODS.len(), 77);
    }

    #[test]
    fn role_policy_limits_system_operations() {
        // 普通用户只能签自己的文件/容器类操作，不能签存储/用户/配置/网络。
        for op in [
            OperationKind::UserCreate,
            OperationKind::UserUpdate,
            OperationKind::UserDelete,
            OperationKind::UserSetPassword,
            OperationKind::SmbSetPassword,
            OperationKind::LinuxUserEnsure,
            OperationKind::LinuxUserSync,
            OperationKind::LinuxUserDelete,
            OperationKind::SmbApply,
            OperationKind::ConfigPatch,
            OperationKind::StoragePoolDestroy,
            OperationKind::DiskWipe,
            OperationKind::NetworkManage,
            OperationKind::NetworkConfirm,
            OperationKind::NetworkRollback,
        ] {
            assert!(
                !op.allowed_for_role(Role::User),
                "{} 不应允许普通用户",
                op.as_str()
            );
            assert!(!op.allowed_for_role(Role::ReadOnly));
        }
        assert!(OperationKind::ConfigPatch.allowed_for_role(Role::Administrator));
        assert!(OperationKind::FilePurge.allowed_for_role(Role::User));
        assert!(!OperationKind::FilePurge.allowed_for_role(Role::ReadOnly));
        assert!(OperationKind::SmbApply.allowed_for_role(Role::Operator));
        assert!(!OperationKind::StoragePoolDestroy.allowed_for_role(Role::Operator));
        for op in [
            OperationKind::NetworkConfirm,
            OperationKind::NetworkRollback,
        ] {
            assert!(op.allowed_for_role(Role::Administrator), "{}", op.as_str());
            assert!(!op.allowed_for_role(Role::Operator), "{}", op.as_str());
            assert!(!op.allowed_for_role(Role::User), "{}", op.as_str());
            assert!(!op.allowed_for_role(Role::ReadOnly), "{}", op.as_str());
        }
    }

    #[test]
    fn user_lifecycle_digests_bind_identity_and_password() {
        let password_hash = password_digest("secret-pass");
        assert_ne!(password_hash, password_digest("other-pass"));
        let base = user_password_digest(7, "alice", 1000, &password_hash);
        assert_eq!(base.len(), 64);
        assert_ne!(base, user_password_digest(8, "alice", 1000, &password_hash));
        assert_ne!(base, user_password_digest(7, "bob", 1000, &password_hash));
        assert_ne!(base, user_password_digest(7, "alice", 1001, &password_hash));
        assert_ne!(base, smb_password_digest(7, "alice", 1000, &password_hash));
        assert_ne!(
            base,
            user_password_digest(7, "alice", 1000, &password_digest("x"))
        );

        let ensure = linux_user_ensure_digest(7, "alice", 1000, 1000, Role::Administrator);
        assert_ne!(
            ensure,
            linux_user_ensure_digest(7, "alice", 1000, 1000, Role::User)
        );
        let sync = linux_user_sync_digest(7, "alice", 1000, 1000, "alice2", 1001, 1001);
        assert_ne!(
            sync,
            linux_user_sync_digest(7, "alice2", 1001, 1001, "alice", 1000, 1000)
        );
        let entry = user_identity_entry_digest(
            OperationKind::UserUpdate,
            7,
            "alice",
            1000,
            1000,
            Role::User,
        );
        assert_ne!(
            entry,
            user_identity_entry_digest(
                OperationKind::UserUpdate,
                8,
                "alice",
                1000,
                1000,
                Role::User,
            )
        );
        assert_ne!(
            entry,
            user_identity_entry_digest(
                OperationKind::UserUpdate,
                7,
                "alice",
                1000,
                1000,
                Role::Administrator,
            )
        );
        let create = user_create_digest(7, "alice", 1000, 1000, Role::User);
        assert_eq!(
            create,
            operation_digest(
                OperationKind::UserCreate,
                "user:7",
                &serde_json::json!({
                    "user_id": 7,
                    "username": "alice",
                    "uid": 1000,
                    "gid": 1000,
                    "role": "user",
                }),
            )
        );
        assert_ne!(
            create,
            user_create_digest(8, "alice", 1000, 1000, Role::User)
        );
        assert_ne!(create, user_create_digest(7, "bob", 1000, 1000, Role::User));
        assert_ne!(
            create,
            user_create_digest(7, "alice", 1000, 1000, Role::Administrator)
        );

        let update = user_update_digest(7, "alice", 1000, 1000, Role::User);
        assert_eq!(
            update,
            operation_digest(
                OperationKind::UserUpdate,
                "user:7",
                &serde_json::json!({
                    "username": "alice",
                    "uid": 1000,
                    "gid": 1000,
                    "role": "user",
                }),
            )
        );
        assert_ne!(
            update,
            user_update_digest(8, "alice", 1000, 1000, Role::User)
        );
        assert_ne!(
            update,
            user_create_digest(7, "alice", 1000, 1000, Role::User)
        );

        assert_eq!(parse_user_target("user:7"), Some(7));
        for bad in ["user:0", "user:-1", "user:07", "user:+7", "alice", "user:"] {
            assert_eq!(parse_user_target(bad), None, "{bad}");
        }
    }

    #[test]
    fn smb_apply_and_config_patch_digests_bind_payload() {
        let shares = vec![
            SmbShareSpec {
                name: "media".to_owned(),
                path: "/mnt/media".to_owned(),
                read_only: false,
                comment: Some("media".to_owned()),
            },
            SmbShareSpec {
                name: "docs".to_owned(),
                path: "/mnt/docs".to_owned(),
                read_only: true,
                comment: None,
            },
        ];
        let base = smb_apply_digest(true, &shares);
        // 拼接顺序不影响摘要（按名称排序）。
        let mut reversed = shares.clone();
        reversed.reverse();
        assert_eq!(base, smb_apply_digest(true, &reversed));
        assert_ne!(base, smb_apply_digest(false, &shares));

        let patch = serde_json::json!({ "hostname": "nas.local" });
        let other = serde_json::json!({ "hostname": "evil.local" });
        assert_eq!(config_patch_digest(&patch).len(), 64);
        assert_ne!(config_patch_digest(&patch), config_patch_digest(&other));
    }

    #[test]
    fn audit_archive_digests_bind_target_and_action() {
        let policy = audit_archive_policy_digest();
        let run = audit_archive_run_digest();
        assert_eq!(policy.len(), 64);
        assert_eq!(run.len(), 64);
        assert_ne!(policy, run);
        assert_eq!(
            policy,
            operation_digest(
                OperationKind::AuditArchive,
                "audit/archive",
                &serde_json::json!({ "action": "audit.archive.policy" }),
            )
        );
        assert_eq!(
            run,
            operation_digest(
                OperationKind::AuditArchive,
                "audit/archive",
                &serde_json::json!({ "action": "audit.archive.run" }),
            )
        );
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

#[cfg(test)]
mod storage_rpc_tests {
    use super::*;
    use serde_json::json;

    fn ticket_use(op: OperationKind, target: &str, digest: &str) -> TicketUse {
        TicketUse {
            token: TicketToken::new("token"),
            op,
            target: target.to_owned(),
            operation_digest: digest.to_owned(),
        }
    }

    fn create_params() -> StorageCreatePoolParams {
        StorageCreatePoolParams {
            ticket: ticket_use(OperationKind::StoragePoolCreate, "pool/media", "digest"),
            name: "media".to_owned(),
            filesystem: StorageFilesystem::Btrfs,
            devices: vec![
                StorageDeviceId::by_id("ata-a"),
                StorageDeviceId::by_id("ata-b"),
            ],
            mount_path: "/mnt/media".to_owned(),
            data_profile: Some("raid1".to_owned()),
            metadata_profile: Some("raid1".to_owned()),
            root_uid: None,
            root_gid: None,
        }
    }

    #[test]
    fn device_ids_round_trip_and_map_to_stable_paths() {
        let id = StorageDeviceId::by_id("ata-WDC_WD40EFRX");
        assert_eq!(id.as_path(), "/dev/disk/by-id/ata-WDC_WD40EFRX");
        assert_eq!(id.kind.as_str(), "by_id");
        assert_eq!(
            StorageDeviceId::new(StorageIdKind::PartUuid, "0123abcd").as_path(),
            "/dev/disk/by-partuuid/0123abcd"
        );
        assert_eq!(
            StorageDeviceId::new(StorageIdKind::Uuid, "11111111").as_path(),
            "/dev/disk/by-uuid/11111111"
        );
        assert!(id.is_well_formed());
        assert!(!StorageDeviceId::by_id("ata/../etc").is_well_formed());
        assert!(!StorageDeviceId::by_id(" ").is_well_formed());
        assert_eq!(StorageIdKind::from_arg("by_id"), Some(StorageIdKind::ById));
        assert_eq!(StorageIdKind::from_arg("sda"), None);

        let json = serde_json::to_string(&id).expect("serialize");
        assert_eq!(json, r#"{"kind":"by_id","value":"ata-WDC_WD40EFRX"}"#);
        let back: StorageDeviceId = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, id);
    }

    #[test]
    fn device_ids_parse_from_stable_paths() {
        assert_eq!(
            StorageDeviceId::from_path("/dev/disk/by-id/ata-demo"),
            Some(StorageDeviceId::by_id("ata-demo"))
        );
        assert_eq!(
            StorageDeviceId::from_path("/dev/disk/by-partuuid/0123"),
            Some(StorageDeviceId::new(StorageIdKind::PartUuid, "0123"))
        );
        assert_eq!(
            StorageDeviceId::from_path("/dev/disk/by-uuid/1111"),
            Some(StorageDeviceId::new(StorageIdKind::Uuid, "1111"))
        );
        // CLI 的裸 by-id 写法。
        assert_eq!(
            StorageDeviceId::from_path("ata-demo"),
            Some(StorageDeviceId::by_id("ata-demo"))
        );
        // 内核名与越界路径一律拒绝（裸值也拒绝内核名）。
        assert_eq!(StorageDeviceId::from_path("/dev/sda"), None);
        assert_eq!(StorageDeviceId::from_path("sda"), None);
        assert_eq!(StorageDeviceId::from_path("sdb1"), None);
        assert_eq!(StorageDeviceId::from_path("nvme0n1"), None);
        assert_eq!(StorageDeviceId::from_path("dm-0"), None);
        // 但 by-id 前缀的裸值（CLI 写法）仍然接受。
        assert_eq!(
            StorageDeviceId::from_path("nvme-eui.0025"),
            Some(StorageDeviceId::by_id("nvme-eui.0025"))
        );
        assert_eq!(StorageDeviceId::from_path("/dev/disk/by-id/"), None);
        assert_eq!(StorageDeviceId::from_path(""), None);
        assert_eq!(StorageDeviceId::from_path("/etc/passwd"), None);
    }

    #[test]
    fn filesystem_parsing_is_explicit() {
        assert_eq!(
            StorageFilesystem::from_arg("btrfs"),
            Some(StorageFilesystem::Btrfs)
        );
        assert_eq!(StorageFilesystem::from_arg("xfs"), None);
        assert_eq!(StorageFilesystem::Ext4.as_str(), "ext4");
    }

    #[test]
    fn storage_create_pool_round_trips_with_ticket() {
        let request = Request::new(RpcRequest::StorageCreatePool(create_params()));
        let bytes = serde_json::to_vec(&request).expect("serialize");
        // 票据字段被扁平化到 params 里，Helper 可以直接取到。
        let value: serde_json::Value = serde_json::from_slice(&bytes).expect("decode");
        assert_eq!(value["method"], "storage_create_pool");
        assert_eq!(value["params"]["token"], "token");
        assert_eq!(value["params"]["op"], "storage_pool_create");
        assert_eq!(value["params"]["target"], "pool/media");

        let decoded = Request::decode(&bytes).expect("decode");
        assert_eq!(decoded.body.method(), "storage_create_pool");
        let usage = decoded.body.ticket_use().expect("高危方法必须带票据");
        assert_eq!(usage.op, OperationKind::StoragePoolCreate);
        assert_eq!(usage.target, "pool/media");
        match decoded.body {
            RpcRequest::StorageCreatePool(params) => {
                assert_eq!(params.devices.len(), 2);
                assert_eq!(params.data_profile.as_deref(), Some("raid1"));
            }
            other => panic!("期望 StorageCreatePool，实际 {other:?}"),
        }
    }

    #[test]
    fn import_operation_has_its_own_kind_and_string() {
        assert_eq!(
            OperationKind::StoragePoolImport.as_str(),
            "storage.pool.import"
        );
        // serde 名（snake_case）与 dotted 名都要稳定：CLI 两种写法都能解析。
        let serde_name = serde_json::to_string(&OperationKind::StoragePoolImport).expect("json");
        assert_eq!(serde_name, r#""storage_pool_import""#);

        let request = Request::new(RpcRequest::StorageImportPool(StorageImportPoolParams {
            ticket: ticket_use(OperationKind::StoragePoolImport, "pool/old", "digest"),
            name: "old".to_owned(),
            filesystem: StorageFilesystem::Ext4,
            fs_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
            devices: vec![StorageDeviceId::by_id("ata-a")],
            mount_path: "/mnt/old".to_owned(),
            data_profile: None,
            metadata_profile: None,
            root_uid: None,
            root_gid: None,
        }));
        let decoded =
            Request::decode(&serde_json::to_vec(&request).expect("serialize")).expect("decode");
        assert_eq!(decoded.body.method(), "storage_import_pool");
        assert_eq!(
            decoded.body.ticket_use().map(|usage| usage.op),
            Some(OperationKind::StoragePoolImport)
        );
    }

    #[test]
    fn every_high_risk_storage_method_exposes_a_ticket() {
        let requested = ticket_use(OperationKind::Mount, "pool/uuid", "digest");
        let requests = vec![
            Request::new(RpcRequest::StorageCreatePool(create_params())),
            Request::new(RpcRequest::StorageImportPool(StorageImportPoolParams {
                ticket: ticket_use(OperationKind::StoragePoolImport, "pool/old", "digest"),
                name: "old".to_owned(),
                filesystem: StorageFilesystem::Ext4,
                fs_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
                devices: vec![StorageDeviceId::by_id("ata-a")],
                mount_path: "/mnt/old".to_owned(),
                data_profile: None,
                metadata_profile: None,
                root_uid: None,
                root_gid: None,
            })),
            Request::new(RpcRequest::StorageMount(StorageMountParams {
                ticket: requested.clone(),
                pool_id: "22222222-2222-3333-4444-555555555555".to_owned(),
                filesystem: StorageFilesystem::Btrfs,
                fs_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
                mount_path: "/mnt/media".to_owned(),
                devices: vec![StorageDeviceId::by_id("ata-a")],
            })),
            Request::new(RpcRequest::StorageUnmount(StorageUnmountParams {
                ticket: ticket_use(OperationKind::Unmount, "pool/uuid", "digest"),
                pool_id: "22222222-2222-3333-4444-555555555555".to_owned(),
                pool_name: "media".to_owned(),
                fs_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
                mount_path: "/mnt/media".to_owned(),
            })),
            Request::new(RpcRequest::StorageScrub(StorageScrubParams {
                ticket: ticket_use(OperationKind::FilesystemCheck, "pool/uuid", "digest"),
                pool_id: "22222222-2222-3333-4444-555555555555".to_owned(),
                fs_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
                mount_path: "/mnt/media".to_owned(),
            })),
            Request::new(RpcRequest::StorageBtrfsDeviceAdd(
                StorageBtrfsDeviceAddParams {
                    ticket: ticket_use(OperationKind::BtrfsDeviceAdd, "pool/uuid", "digest"),
                    pool_id: "22222222-2222-3333-4444-555555555555".to_owned(),
                    pool_name: "media".to_owned(),
                    fs_uuid: "11111111-1111-1111-1111-555555555555".to_owned(),
                    mount_path: "/mnt/media".to_owned(),
                    device: StorageDeviceId::by_id("ata-new"),
                    existing_devices: vec![StorageDeviceId::by_id("ata-a")],
                },
            )),
            Request::new(RpcRequest::StorageDestroyPool(StorageDestroyPoolParams {
                ticket: ticket_use(OperationKind::StoragePoolDestroy, "pool/uuid", "digest"),
                pool_id: "22222222-2222-3333-4444-555555555555".to_owned(),
                name: "media".to_owned(),
                filesystem: StorageFilesystem::Btrfs,
                fs_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
                devices: vec![StorageDeviceId::by_id("ata-a")],
                mount_path: "/mnt/media".to_owned(),
            })),
            Request::new(RpcRequest::StorageWipeDevice(StorageWipeDeviceParams {
                ticket: ticket_use(OperationKind::DiskWipe, "/dev/disk/by-id/ata-a", "digest"),
                device: StorageDeviceId::by_id("ata-a"),
                level: "signatures".to_owned(),
            })),
        ];

        for request in requests {
            let method = request.body.method();
            assert!(KNOWN_METHODS.contains(&method), "{method} 未登记");
            assert!(request.body.ticket_use().is_some(), "{method} 必须携带票据");
            // 序列化 → 反序列化 → 方法名保持不变（防止 flatten 破坏 tagged enum）。
            let bytes = serde_json::to_vec(&request).expect("serialize");
            let decoded = Request::decode(&bytes).expect("decode");
            assert_eq!(decoded.body.method(), method);
        }

        // 只读方法不需要票据。
        let list = Request::new(RpcRequest::StorageListDevices(
            StorageListDevicesParams::default(),
        ));
        assert!(list.body.ticket_use().is_none());
        assert_eq!(list.body.method(), "storage_list_devices");
    }

    #[test]
    fn storage_result_payloads_round_trip() {
        let list = StorageDeviceList {
            items: vec![StorageDeviceInfo {
                id: "ata-a".to_owned(),
                path: "/dev/sda".to_owned(),
                name: "sda".to_owned(),
                model: Some("Demo".to_owned()),
                serial: Some("SN1".to_owned()),
                vendor: None,
                size_bytes: 1_000,
                kind: "disk".to_owned(),
                transport: "sata".to_owned(),
                stable_id: Some("/dev/disk/by-id/ata-a".to_owned()),
                stable_id_kind: Some("by_id".to_owned()),
                filesystem_uuid: Some("11111111-2222-3333-4444-555555555555".to_owned()),
                smart: StorageSmartInfo {
                    health: "passed".to_owned(),
                    temperature_celsius: Some(31),
                    power_on_hours: Some(12),
                    message: None,
                },
                system_disk: false,
                locked: false,
                lock_reason: None,
                mounted: false,
                filesystem: None,
                in_use_by: None,
                non_filesystem_signature: None,
            }],
        };
        let id = RequestId::new();
        let response = Response::ok(id, RpcResult::StorageDevices(list.clone()));
        let round_trip: Response =
            serde_json::from_slice(&serde_json::to_vec(&response).expect("serialize"))
                .expect("decode");
        match round_trip.result {
            RpcResult::StorageDevices(value) => assert_eq!(value, list),
            other => panic!("期望 StorageDevices，实际 {other:?}"),
        }

        let outcome = StorageOperationOutcome {
            operation: OperationKind::StoragePoolCreate.as_str().to_owned(),
            target: storage_pool_target("media"),
            plan_digest: "abc".to_owned(),
            steps: vec![StorageStepReport {
                index: 0,
                program: "mkfs.btrfs".to_owned(),
                command: "mkfs.btrfs -f /dev/disk/by-id/ata-a".to_owned(),
                status: "success".to_owned(),
                exit_code: Some(0),
                output_tail: None,
                duration_ms: 3,
            }],
            fs_uuid: Some("11111111-2222-3333-4444-555555555555".to_owned()),
            message: None,
        };
        let response = Response::ok(id, RpcResult::StorageOperation(outcome.clone()));
        let round_trip: Response =
            serde_json::from_slice(&serde_json::to_vec(&response).expect("serialize"))
                .expect("decode");
        match round_trip.result {
            RpcResult::StorageOperation(value) => assert_eq!(value, outcome),
            other => panic!("期望 StorageOperation，实际 {other:?}"),
        }
    }

    #[test]
    fn create_target_and_digest_are_stable_and_key_order_independent() {
        assert_eq!(storage_pool_target(" media "), "pool/media");
        let plan = json!({"kind": "create_pool", "name": "media"});
        let base = operation_digest(
            OperationKind::StoragePoolCreate,
            &storage_pool_target("media"),
            &plan,
        );
        assert_ne!(
            base,
            operation_digest(
                OperationKind::StoragePoolCreate,
                &storage_pool_target("other"),
                &plan
            )
        );
        assert_eq!(
            base,
            operation_digest(
                OperationKind::StoragePoolCreate,
                "pool/media",
                &serde_json::json!({"name": "media", "kind": "create_pool"})
            ),
            "键顺序不应影响摘要"
        );
    }

    #[test]
    fn pool_action_digests_match_the_cli_formula() {
        let pool_id = "22222222-2222-3333-4444-555555555555";
        assert_eq!(storage_pool_id_target(&format!(" {pool_id} ")), pool_id);

        // CLI：reauth storage.mount <pool-id> --plan '{"pool_id":..,"action":"storage.mount"}'
        assert_eq!(
            storage_pool_action_digest(OperationKind::Mount, pool_id),
            operation_digest(
                OperationKind::Mount,
                pool_id,
                &serde_json::json!({ "pool_id": pool_id, "action": "storage.mount" })
            )
        );
        assert_eq!(
            storage_pool_action_digest(OperationKind::Unmount, pool_id),
            operation_digest(
                OperationKind::Unmount,
                pool_id,
                &serde_json::json!({ "pool_id": pool_id, "action": "storage.unmount" })
            )
        );
        assert_eq!(
            storage_pool_action_digest(OperationKind::FilesystemCheck, pool_id),
            operation_digest(
                OperationKind::FilesystemCheck,
                pool_id,
                &serde_json::json!({ "pool_id": pool_id, "action": "storage.filesystem.check" })
            )
        );
        assert_eq!(
            storage_pool_action_digest(OperationKind::StoragePoolDelete, pool_id),
            operation_digest(
                OperationKind::StoragePoolDelete,
                pool_id,
                &serde_json::json!({ "pool_id": pool_id, "action": "storage.pool.delete" })
            )
        );

        // 三个动作的摘要互不相同：卸载不能当销毁用。
        assert_ne!(
            storage_pool_action_digest(OperationKind::Unmount, pool_id),
            storage_pool_destroy_digest(pool_id, "media")
        );
        assert_eq!(
            storage_pool_destroy_digest(pool_id, "media"),
            operation_digest(
                OperationKind::StoragePoolDestroy,
                pool_id,
                &serde_json::json!({
                    "pool_id": pool_id,
                    "name": "media",
                    "action": "storage.pool.destroy"
                })
            )
        );
    }

    #[test]
    fn wipe_digest_matches_the_cli_formula_and_keeps_the_raw_level() {
        let stable_id = "/dev/disk/by-id/ata-a";
        assert_eq!(
            storage_wipe_digest(stable_id, "full-zero"),
            operation_digest(
                OperationKind::DiskWipe,
                stable_id,
                &serde_json::json!({ "stable_id": stable_id, "level": "full-zero" })
            )
        );
        // 两种拼写是不同的授权（原样进入摘要），Helper 用收到的原文重算。
        assert_ne!(
            storage_wipe_digest(stable_id, "full-zero"),
            storage_wipe_digest(stable_id, "full_zero")
        );
    }
}

#[cfg(test)]
mod compose_digest_tests {
    use super::*;

    #[test]
    fn up_digest_binds_compose_content() {
        let safe = "services:\n  web:\n    image: nginx:1.27\n";
        let other = "services:\n  web:\n    image: nginx:1.28\n";
        let base = compose_action_digest(ComposeAction::Up, "demo", Some(safe));
        assert_eq!(base.len(), 64);
        // 与 web/src/lib/digest.ts（sha256Hex + composeActionPlan + operationDigest）
        // 对同一输入的独立计算结果一致，保证前端/ Core/Helper 三端摘要不漂移。
        assert_eq!(
            base,
            "f6f0324ecc65e2346d703d6be8570af162797edb3121c00fa3430ffe4cca59e7"
        );
        assert_ne!(
            base,
            compose_action_digest(ComposeAction::Up, "demo", Some(other))
        );
        assert_ne!(base, compose_action_digest(ComposeAction::Up, "demo", None));
        assert_ne!(
            base,
            compose_action_digest(ComposeAction::Up, "other", Some(safe))
        );
        assert_eq!(
            base,
            operation_digest(
                OperationKind::ComposeManage,
                "demo",
                &serde_json::json!({
                    "action": "up",
                    "project": "demo",
                    "compose_sha256": crate::app::sha256_hex(safe),
                }),
            )
        );
        assert_eq!(
            compose_action_digest(ComposeAction::Up, "demo", None),
            "ab70b93a38812be18844eb0ef3eb7fc6b6aa702cb0071dbe48f0ee154fbdb8b0"
        );
        assert_eq!(
            compose_action_digest(ComposeAction::Up, "demo", None),
            operation_digest(
                OperationKind::ComposeManage,
                "demo",
                &serde_json::json!({
                    "action": "up",
                    "project": "demo",
                    "compose_sha256": "",
                }),
            )
        );
    }

    #[test]
    fn non_up_digests_bind_action_and_project() {
        for action in [
            ComposeAction::Start,
            ComposeAction::Stop,
            ComposeAction::Restart,
            ComposeAction::Down,
            ComposeAction::Remove,
        ] {
            let base = compose_action_digest(action, "demo", None);
            if action == ComposeAction::Remove {
                assert_eq!(
                    base,
                    "c4daba1d34614fca9310c8ed7cbc7dc6b09f75f0133b0746c4ce2439029f568a"
                );
            }
            assert_eq!(
                base,
                operation_digest(
                    OperationKind::ComposeManage,
                    "demo",
                    &serde_json::json!({ "action": action.as_str(), "project": "demo" }),
                )
            );
            assert_ne!(
                base,
                compose_action_digest(ComposeAction::Up, "demo", None),
                "{action:?} 不能复用 up 的授权"
            );
            assert_ne!(
                base,
                compose_action_digest(action, "other", None),
                "{action:?} 必须绑定项目"
            );
            for other in [
                ComposeAction::Start,
                ComposeAction::Stop,
                ComposeAction::Restart,
                ComposeAction::Down,
                ComposeAction::Remove,
            ] {
                if other != action {
                    assert_ne!(
                        base,
                        compose_action_digest(other, "demo", None),
                        "{action:?} 不能复用 {other:?} 的授权"
                    );
                }
            }
        }
    }

    #[test]
    fn compose_action_plan_matches_frontend_shape() {
        assert_eq!(
            compose_action_plan(ComposeAction::Up, "demo", Some("abc")),
            serde_json::json!({"action": "up", "project": "demo", "compose_sha256": "abc"})
        );
        assert_eq!(
            compose_action_plan(ComposeAction::Remove, "demo", Some("abc")),
            serde_json::json!({"action": "remove", "project": "demo"})
        );
    }
}
