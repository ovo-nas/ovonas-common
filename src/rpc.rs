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
}

/// 白名单方法名（用于未知方法识别与审计）。
pub const KNOWN_METHODS: &[&str] = &[
    "ping",
    "get_system_info",
    "verify_password",
    "consume_ticket",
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
