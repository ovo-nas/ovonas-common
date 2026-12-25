# ovonas-common

ovoNAS 共享契约 crate：配置、错误模型、RPC 消息、任务/审计/权限/摘要类型。**不依赖任何业务 crate**。

[ovoNAS](https://github.com/ovo-nas/ovonas) 多仓库布局中的核心契约仓库。

## 内容

- `config`：`config.toml` 解析与校验（server / helper / auth / storage / shares / apps / web / logging）。
- `error`：稳定 `codes` 错误码与 `Problem` JSON（`application/problem+json`）。
- `ids`：UUID 强类型（`PoolId`、`TaskId`、`AuditId`、`UserId` 等）。
- `secret`：`SecretString`（不参与 Debug/日志）。
- `audit`：`AuditEvent`、`AuditSource`、`AuditOutcome`、`Actor`。
- `auth`：角色与权限矩阵（RBAC）。
- `app`：商店应用项目名映射、部署/卸载摘要与 Compose 安全子集校验。
- `task`：任务状态与状态机常量。
- `rpc`：
  - 74 个 `KNOWN_METHODS` 的请求/响应契约：系统、认证、票据、身份、共享、配置、运行时、应用部署、存储、文件与回收站；
  - 票据签名数据、`TicketUse`、`operation_digest`（规范化 JSON + SHA-256）；
  - 存储计划摘要助手、Btrfs 设备添加参数/摘要、文件/回收站/批量永久删除参数、审计清空/归档操作类型与应用部署摘要。

## 修改约束

- 新增跨进程数据结构先放这里；Core/Helper/CLI/Web 必须同步契约。
- 不在此 crate 引入 Tokio/Axum/DB/文件系统等运行时依赖。
- 修改 `operation_digest` 或计划 JSON 规则会破坏全部票据兼容性，必须同时更新 Rust 与 Web `digest.ts` 并补测试。

## 构建与检查

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

## 版本与许可

当前 `0.1.0`（Demo 基线）。AGPL-3.0-or-later，见 [LICENSE](LICENSE)。
