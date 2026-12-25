//! ovoNAS 共享契约层。
//!
//! 本 crate **不依赖任何业务 crate**，是 Core / Helper / CLI 之间唯一的结构化契约来源
//! （见 `docs/adr/0001-workspace-layout.md`）。任何跨进程的数据结构都必须先出现在这里。
//!
//! 模块划分：
//! - [`ids`]：强类型的稳定标识（UUID / 数值 ID）。
//! - [`error`]：稳定机器码的错误模型（`application/problem+json`）。
//! - [`config`]：`config.toml` 的结构定义。
//! - [`rpc`]：Core ↔ Helper 的 RPC 消息（带版本 envelope，白名单方法）。
//! - [`task`]：任务状态机与持久化模型。
//! - [`audit`]：审计事件模型。
//! - [`auth`]：角色与权限矩阵。
//! - [`secret`]：不会被打印、Drop 时零化的密码容器。

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod app;
pub mod audit;
pub mod auth;
pub mod config;
pub mod error;
pub mod ids;
pub mod rpc;
pub mod secret;
pub mod settings;
pub mod task;

/// Core / Helper / CLI 共享的构建版本号。
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// 对外 HTTP API 的路径前缀（破坏性变更才升主版本）。
pub const API_PREFIX: &str = "/api/v1";

/// RPC 协议版本，用于 envelope 兼容性检查。
pub const RPC_PROTOCOL_VERSION: u16 = 1;
