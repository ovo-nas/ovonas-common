//! `config.toml` 的结构定义。
//!
//! 原则：配置文件只描述**部署参数**，不描述业务状态；业务状态在 SQLite 中。
//! 未知字段一律允许（前向兼容），但缺失字段有明确默认值。
//! 文件路径默认值遵循 §15 目录规划。

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, codes};

/// 顶层配置。
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Config {
    pub server: ServerConfig,
    pub helper: HelperConfig,
    pub database: DatabaseConfig,
    pub logging: LoggingConfig,
    pub auth: AuthConfig,
    pub storage: StorageConfig,
    pub shares: SharesConfig,
    pub apps: AppsConfig,
    pub runtime: RuntimeConfig,
    pub web: WebConfig,
}

/// Web / API 监听参数。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ServerConfig {
    /// 管理界面与 API 的监听地址。默认只监听回环，由安装脚本按需改为 `0.0.0.0:443`。
    pub bind: String,
    /// 可选的 HTTP 端口，只做 301 跳转到 HTTPS（§12.1）。
    pub http_bind: Option<String>,
    /// 反向代理信任列表；只有在列表中的代理转发头才被采信（§12.1）。
    pub trusted_proxies: Vec<String>,
    /// 面向用户展示的稳定主机名（默认 `ovonas.local`），用于证书 SAN。
    pub hostname: String,
    pub tls: TlsConfig,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8443".to_owned(),
            http_bind: None,
            trusted_proxies: Vec::new(),
            hostname: "ovonas.local".to_owned(),
            tls: TlsConfig::default(),
        }
    }
}

/// TLS 配置。P0 只解析、不启用；证书由本地 CA 签发（P5）。
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct TlsConfig {
    pub enabled: bool,
    pub certificate: Option<PathBuf>,
    pub private_key: Option<PathBuf>,
    /// 由 ovoNAS 自己维护的本地 CA（§12.2）。
    pub local_ca: bool,
}

/// Core → Root Helper 的连接参数。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct HelperConfig {
    pub socket: PathBuf,
    /// Helper 进程必须是 root（uid 0），否则 Core 拒绝连接（SO_PEERCRED 校验）。
    pub peer_uid: u32,
    /// Core 专用用户 `nas` 的 uid；安装脚本创建用户后写入，Helper 只接受该 uid 的连接。
    /// 0 表示"未初始化"，此时 Helper 拒绝任何连接（fail-closed）。
    pub core_uid: u32,
    /// 仅本地开发：允许 Helper 以非 root 运行（`peer_uid != 0`）。
    ///
    /// 生产环境必须为 `false`：Helper 需要 root 才能执行挂载、块设备与切换目标 UID。
    /// 打开后 Core 会接受 `peer_uid` 指定的非 root 进程，**只用于本机体验与集成测试**。
    pub allow_non_root: bool,
    pub timeout_ms: u64,
    /// 一次性授权的签名密钥文件，仅 Helper 需要读取。
    pub ticket_key_file: PathBuf,
    /// 一次性授权有效期（秒），规格建议 ≈120 秒。
    pub ticket_ttl_secs: u64,
    /// Helper 自己持有的 `user_id → 宿主机 uid/gid` 映射文件。
    ///
    /// 文件必须由 Helper（root）以 0600 维护；Core 只能通过 `identity_put`
    /// RPC 请求更新，不能直接改。文件缺失时文件操作一律拒绝（fail-closed）。
    pub identity_map: PathBuf,
}

impl Default for HelperConfig {
    fn default() -> Self {
        Self {
            socket: PathBuf::from("/run/ovonas/helper.sock"),
            peer_uid: 0,
            core_uid: 0,
            allow_non_root: false,
            timeout_ms: 10_000,
            ticket_key_file: PathBuf::from("/var/lib/ovonas/helper-ticket.key"),
            ticket_ttl_secs: 120,
            identity_map: PathBuf::from("/var/lib/ovonas/identity.map"),
        }
    }
}

/// SQLite 参数。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct DatabaseConfig {
    pub path: PathBuf,
    /// 升级前备份目录（§21.4）。
    pub backup_dir: PathBuf,
    pub max_connections: u32,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            path: PathBuf::from("/var/lib/ovonas/database/ovonas.db"),
            backup_dir: PathBuf::from("/var/lib/ovonas/backups"),
            max_connections: 8,
        }
    }
}

/// 日志参数。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct LoggingConfig {
    /// `RUST_LOG` 语法：`info,ovonas_core=debug`。
    pub filter: String,
    pub json: bool,
    pub audit_log: PathBuf,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            filter: "info".to_owned(),
            json: false,
            audit_log: PathBuf::from("/var/log/ovonas/audit.log"),
        }
    }
}

/// 认证与会话参数（§3.1 / §21.1）。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct AuthConfig {
    pub session_absolute_hours: i64,
    pub session_idle_minutes: i64,
    pub login_max_failures: u32,
    pub lockout_minutes: i64,
    /// PAM service 名称，由安装脚本写入 `/etc/pam.d/ovonas`。
    pub pam_service: String,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            session_absolute_hours: 8,
            session_idle_minutes: 30,
            login_max_failures: 5,
            lockout_minutes: 15,
            pam_service: "ovonas".to_owned(),
        }
    }
}

/// 存储相关参数（§4 / §21.3）。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct StorageConfig {
    pub pool_root: PathBuf,
    /// 可选严格模式：固定 `pool_root` 后 Helper 才能开启 `ProtectSystem=strict`（§2.1 / ADR-0010）。
    pub strict_pool_root: bool,
    /// 拒绝把 `/dev/sdX` 当作授权目标后仍然用于展示的开关（默认 false）。
    pub allow_unstable_device_paths: bool,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            pool_root: PathBuf::from("/srv/ovonas-data"),
            strict_pool_root: false,
            allow_unstable_device_paths: false,
        }
    }
}

/// 文件共享协议（§6）：SMB 由 Samba 提供，WebDAV / FTP 由 Core 内置。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct SharesConfig {
    /// 是否启动内置 WebDAV 服务。
    pub webdav_enabled: bool,
    /// WebDAV 监听地址，例如 `0.0.0.0:8080`。
    pub webdav_bind: String,
    /// 是否启动内置 FTP 服务。
    pub ftp_enabled: bool,
    /// FTP 控制端口监听地址，例如 `0.0.0.0:2121`。
    pub ftp_bind: String,
    /// SMB 是否启用（只影响 Core 是否生成/应用 Samba 配置）。
    pub smb_enabled: bool,
    pub smb_workgroup: String,
    /// Helper 写 Samba include 文件的目录（root 可写）。
    pub smb_config_dir: PathBuf,
    /// Samba 主配置里 include 的文件名。
    pub smb_include_file: String,
    /// NFS 是否启用（Core 生成 exports 片段，Helper 写文件并 exportfs -ra）。
    pub nfs_enabled: bool,
    /// NFS exports.d 目录。
    pub nfs_exports_dir: PathBuf,
    /// NFS exports 片段文件名。
    pub nfs_exports_file: String,
}

impl Default for SharesConfig {
    fn default() -> Self {
        Self {
            webdav_enabled: false,
            webdav_bind: "127.0.0.1:8080".to_owned(),
            ftp_enabled: false,
            ftp_bind: "127.0.0.1:2121".to_owned(),
            smb_enabled: false,
            smb_workgroup: "WORKGROUP".to_owned(),
            smb_config_dir: PathBuf::from("/etc/samba/ovonas.d"),
            smb_include_file: "ovonas-shares.conf".to_owned(),
            nfs_enabled: false,
            nfs_exports_dir: PathBuf::from("/etc/exports.d"),
            nfs_exports_file: "ovonas.exports".to_owned(),
        }
    }
}

/// 应用目录与部署目录（§7 / §8）。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct AppsConfig {
    /// 本地 Catalog 目录：递归查找 `app.yaml`（官方/社区仓库检出后放这里）。
    pub catalog_dir: PathBuf,
    /// 应用部署文件目录（compose / override / .env）；后续由 Helper 写入。
    pub apps_dir: PathBuf,
}

impl Default for AppsConfig {
    fn default() -> Self {
        Self {
            catalog_dir: PathBuf::from("/var/lib/ovonas/catalog"),
            apps_dir: PathBuf::from("/var/lib/ovonas/apps"),
        }
    }
}

/// 用户态 Podman 运行时路径（Helper 以映射 Linux 用户执行）。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct RuntimeConfig {
    /// 每个用户独立的 rootless 存储根目录（`<state_dir>/<uid>`）。
    pub state_dir: PathBuf,
    /// 每个用户独立的 `XDG_RUNTIME_DIR` 根目录（`<run_dir>/<uid>`）。
    pub run_dir: PathBuf,
    /// 用户态从属 UID 映射文件（由 Helper 按需补充范围）。
    pub subuid_file: PathBuf,
    /// 用户态从属 GID 映射文件。
    pub subgid_file: PathBuf,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            state_dir: PathBuf::from("/var/lib/ovonas-runtime"),
            run_dir: PathBuf::from("/run/ovonas-runtime"),
            subuid_file: PathBuf::from("/etc/subuid"),
            subgid_file: PathBuf::from("/etc/subgid"),
        }
    }
}

/// 前端静态资源（§21.4：随 Core 发布）。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct WebConfig {
    pub dist_dir: PathBuf,
    /// 开发模式下允许的跨域来源；生产环境应留空并同源部署。
    pub dev_origins: Vec<String>,
    /// 仅开发/测试：Helper 配置写回不可用时允许 Core 本地写 config.toml。
    /// 生产环境必须保持 false，避免绕过 Helper 校验与审计。
    pub allow_local_settings_fallback: bool,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            dist_dir: PathBuf::from("/usr/lib/ovonas/web"),
            dev_origins: Vec::new(),
            allow_local_settings_fallback: false,
        }
    }
}

impl Config {
    /// 从文件加载；文件不存在时返回错误（安装脚本负责生成初始文件）。
    pub fn load(path: impl AsRef<Path>) -> Result<Self, Error> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path).map_err(|error| {
            Error::Config(format!("无法读取配置文件 {}：{error}", path.display()))
        })?;
        Self::from_toml(&text)
    }

    pub fn from_toml(text: &str) -> Result<Self, Error> {
        let config: Self = toml::from_str(text)
            .map_err(|error| Error::Config(format!("无法解析 TOML：{error}")))?;
        config.validate()?;
        Ok(config)
    }

    /// 结构性校验；语义校验（例如容器内是否真的存在该路径）留给启动流程。
    pub fn validate(&self) -> Result<(), Error> {
        let server_bind = self
            .server
            .bind
            .parse::<std::net::SocketAddr>()
            .map_err(|_| {
                Error::Config(format!(
                    "server.bind 必须是 host:port 形式（当前：{}）",
                    self.server.bind
                ))
            })?;
        if !server_bind.ip().is_loopback() && !self.server.tls.enabled {
            return Err(Error::Config(
                "server.bind 非回环监听必须启用 [server.tls]（或仅绑定回环并由 HTTPS 反向代理转发）"
                    .to_owned(),
            ));
        }
        if self.server.tls.enabled {
            let cert = self.server.tls.certificate.as_ref().ok_or_else(|| {
                Error::Config("server.tls.enabled=true 时必须配置 certificate".to_owned())
            })?;
            let key = self.server.tls.private_key.as_ref().ok_or_else(|| {
                Error::Config("server.tls.enabled=true 时必须配置 private_key".to_owned())
            })?;
            if !cert.is_file() || !key.is_file() {
                return Err(Error::Config(format!(
                    "TLS 证书或私钥文件不存在：{} / {}",
                    cert.display(),
                    key.display()
                )));
            }
        }
        if !self.helper.socket.is_absolute() {
            return Err(Error::Config("helper.socket 必须是绝对路径".to_owned()));
        }
        if self.helper.ticket_ttl_secs == 0 || self.helper.ticket_ttl_secs > 600 {
            return Err(Error::Config(
                "helper.ticket_ttl_secs 必须在 1..=600 秒之间（规格建议 120 秒）".to_owned(),
            ));
        }
        if !self.database.path.is_absolute() {
            return Err(Error::Config("database.path 必须是绝对路径".to_owned()));
        }
        if !self.storage.pool_root.is_absolute() {
            return Err(Error::Config(
                "storage.pool_root 必须是绝对路径（严格沙箱依赖它）".to_owned(),
            ));
        }
        for (key, value) in [
            ("shares.webdav_bind", &self.shares.webdav_bind),
            ("shares.ftp_bind", &self.shares.ftp_bind),
        ] {
            let addr = value.parse::<std::net::SocketAddr>().map_err(|_| {
                Error::Config(format!("{key} 必须是 host:port 形式（当前：{value}）"))
            })?;
            let enabled = match key {
                "shares.webdav_bind" => self.shares.webdav_enabled,
                _ => self.shares.ftp_enabled,
            };
            if enabled && !addr.ip().is_loopback() && !self.server.tls.enabled {
                return Err(Error::Config(format!(
                    "{key} 非回环明文监听被拒绝：请启用 [server.tls] 或仅绑定 127.0.0.1"
                )));
            }
        }
        if !self.apps.catalog_dir.is_absolute() || !self.apps.apps_dir.is_absolute() {
            return Err(Error::Config(
                "apps.catalog_dir 与 apps.apps_dir 必须是绝对路径".to_owned(),
            ));
        }
        for (key, path) in [
            ("runtime.state_dir", &self.runtime.state_dir),
            ("runtime.run_dir", &self.runtime.run_dir),
            ("runtime.subuid_file", &self.runtime.subuid_file),
            ("runtime.subgid_file", &self.runtime.subgid_file),
        ] {
            if !path.is_absolute() {
                return Err(Error::Config(format!("{key} 必须是绝对路径")));
            }
        }
        if self.shares.smb_enabled && !self.shares.smb_config_dir.is_absolute() {
            return Err(Error::Config(
                "shares.smb_config_dir 必须是绝对路径".to_owned(),
            ));
        }
        if self.shares.nfs_enabled && !self.shares.nfs_exports_dir.is_absolute() {
            return Err(Error::Config(
                "shares.nfs_exports_dir 必须是绝对路径".to_owned(),
            ));
        }
        if self.auth.pam_service.trim().is_empty() {
            return Err(Error::Config("auth.pam_service 不能为空".to_owned()));
        }
        if self.auth.session_absolute_hours <= 0 || self.auth.session_idle_minutes <= 0 {
            return Err(Error::Config("会话过期时间必须为正数（§21.1）".to_owned()));
        }
        if self.auth.login_max_failures == 0 {
            return Err(Error::Config("auth.login_max_failures 不能为 0".to_owned()));
        }
        if self.helper.peer_uid != 0 && !self.helper.allow_non_root {
            return Err(Error::Config(format!(
                "{}: Helper 必须以 root 运行（peer_uid=0）；仅本地开发可设 [helper].allow_non_root = true",
                codes::RPC_PEER_REJECTED
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        Config::default().validate().expect("默认配置应通过校验");
    }

    #[test]
    fn partial_toml_uses_defaults() {
        let config = Config::from_toml("[server]\nbind = \"127.0.0.1:9443\"\n").expect("解析");
        assert_eq!(config.server.bind, "127.0.0.1:9443");
        assert_eq!(config.helper.ticket_ttl_secs, 120);
        assert_eq!(config.storage.pool_root, PathBuf::from("/srv/ovonas-data"));
    }

    #[test]
    fn rejects_bad_ticket_ttl() {
        let text = "[helper]\nticket_ttl_secs = 0\n";
        assert!(Config::from_toml(text).is_err());
    }

    #[test]
    fn rejects_invalid_bind_address() {
        let text = "[server]\nbind = \"not-a-socket\"\n";
        assert!(Config::from_toml(text).is_err());
    }

    #[test]
    fn rejects_relative_paths() {
        let text = "[database]\npath = \"data/ovonas.db\"\n";
        assert!(Config::from_toml(text).is_err());

        let text = "[storage]\npool_root = \"srv/ovonas-data\"\n";
        assert!(Config::from_toml(text).is_err());
    }

    #[test]
    fn rejects_empty_pam_service() {
        let text = "[auth]\npam_service = \"  \"\n";
        assert!(Config::from_toml(text).is_err());
    }

    #[test]
    fn rejects_non_root_helper_by_default() {
        let text = "[helper]\npeer_uid = 1000\n";
        assert!(Config::from_toml(text).is_err());
    }

    #[test]
    fn allows_non_root_helper_only_with_explicit_flag() {
        let text = "[helper]\npeer_uid = 1000\nallow_non_root = true\n";
        let config = Config::from_toml(text).expect("开发模式配置应通过");
        assert_eq!(config.helper.peer_uid, 1000);
        assert!(config.helper.allow_non_root);
    }
}
