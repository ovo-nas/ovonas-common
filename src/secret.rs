//! 密码容器。
//!
//! 规格 §21.1：Core 只转发密码，不保存、不写日志、用完零化。
//! 这里提供最小实现：`Debug` 打码、`Drop` 时 `zeroize`。
//!
//! 注意：serde 反序列化过程中 `serde_json` 会短暂持有原始字符串副本，
//! 该副本无法被本类型控制。RPC 侧因此限制帧大小并禁止记录请求体（见 `ovonas-rpc`）。

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// 不应出现在日志或调试输出中的字符串。
#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// 显式取值。调用点应当尽量少，并且不得写日志。
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(***)")
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_does_not_leak() {
        let secret = SecretString::new("hunter2");
        assert_eq!(format!("{secret:?}"), "SecretString(***)");
        assert_eq!(secret.expose(), "hunter2");
    }

    #[test]
    fn json_round_trip_is_transparent() {
        let secret: SecretString = serde_json::from_str("\"abc\"").expect("deserialize");
        assert_eq!(secret.expose(), "abc");
    }
}
