<!-- Copyright (c) 2026 OpenAgenet contributors -->
<!--
Initial author: JINLIANG XU
Email: jlxufly@gmail.com
-->

# OAN身份网关

[English](README.md) | [简体中文](README.zh-CN.md)

`oan-identity-gateway`是OpenAgenet（OAN）的共享流量身份执行组件，适用于企业、多租户、私有网络和远程签名环境。它在请求到达业务后端之前执行身份运行时给出的身份和VP核验决策。

当多个服务或租户需要统一管理的入站和出站边界时，可以部署身份网关。它把普通网络转发和已验证身份上下文组合起来，但明确区分二者：TLS或代理连通性只建立通信通道，身份运行时证据才确定通道上的OAN主体、凭证、VP、请求绑定和策略结论。

现有HTTP、MCP或A2A后端可以通过网关接入OAN身份，而无需自身成为凭证存储或密码学验证器。每条租户路由配置受保护后端、本地身份运行时身份、VP策略、超时和后端凭证；下游业务只接收业务授权和审计关联所需的已验证主体及不透明回执。

该组件适合企业网关、共享智能体平台、私有网络入口、跨主机部署以及使用KMS、HSM或远程签名器的环境。单一应用可以直接嵌入身份运行时；当路由与身份执行需要作为独立基础设施运营时，身份网关更有价值。

身份网关不建立另一套身份存储。长期密钥、凭证选择、VC/VP验证、策略和回执由`oan-identity-runtime`或配置的KMS/HSM签名端负责。

## 当前能力

- 具有租户和路由隔离的HTTP转发；
- Unix Socket与Windows命名管道身份运行时IPC；
- 调用方、代理、目标、请求、载荷、有效期和委托绑定；
- 入站身份信封核验和已验证主体传递；
- 出站请求签名和响应证明验证；
- 路由级`disabled`、`optional`和`required` VP策略；
- 持有方VP请求验证和VP创建；
- 后端分发前的VP与信任状态核验；
- Ed25519、SM2和ML-DSA-44 VP边界；
- 请求、响应、IPC和VP大小限制；
- 带终止证明的SSE转发；
- 保留头清理、后端凭证和绕过保护；
- 配置检查及启动前检查。

对入站流量，网关从受信任配置选择路由，通过身份运行时验证签名身份信封，执行该路由的VP策略，移除不可信身份和转发头，再生成只包含有界验证上下文的后端请求。对端提交的DID、租户、回执或VP声明不能直接选择后端。

对出站流量，网关由身份运行时验证对端VP请求，选择配置的本地身份和合格凭证，创建绑定VP并签署请求，再核验响应证明。重定向、重试和超时受到限制，避免基础设施层在业务结果已经不确定时重复执行调用。

多租户模型同时绑定调用方、租户、身份、路由、对端、操作、会话、载荷摘要和回执。一个租户不能复用另一个租户的挑战或核验结果；可选VP模式也不会把已经提供但无效的VP降级为匿名流量。

流式响应可以临时转发，同时保留终止证明；要求可信结果的客户端只有在身份运行时验证终止证明后才释放输出。流中断不会得到伪造成功响应，也不会自动重放业务请求。

运维控制包括正文和VP大小限制、运行时与后端超时、认证IPC、后端凭证、保留头过滤、进程与所有者检查、诊断脱敏和离线预检。组件因此可用于本地、私有和生产拓扑，无需嵌入演示专用端口、账号或业务编排。

## 部署模型

```text
客户端 / 智能体
       |
       v
 OAN身份网关 ---- 认证IPC ---- OAN身份运行时
       |
       v
 租户路由 / 私有后端
```

租户和路由只能来自受信任配置及运行时验证上下文，调用方提交的转发头或身份头不能选择租户、身份、VP策略或核验回执。

## VP执行

每条可信路由可以配置`vpMode`、`vpProfile`、`vpIdentityRef`、最大VP大小和运行时超时。`required`模式只有在身份信封、VP、内嵌VC、当前信任状态和HTTP请求绑定全部通过后才向后端分发；`optional`模式允许VP缺席，但不会放行已提供却无效的VP。

出站流程由身份运行时验证VP请求，并使用配置的Ed25519、SM2或ML-DSA-44身份创建VP。完整凭证和证明值不会写入普通请求头或日志。

## 配置与运行

以[`examples/config.json`](examples/config.json)为起点：

```powershell
cargo run -- capabilities
cargo run -- check-config examples/config.json
cargo run -- check-serving-config examples/config.json
cargo run -- serve examples/config.json
```

## 构建与测试

本仓需要相邻目录中的`oan-protocol-common`。

```powershell
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
```

组件集成用例见[`test-cases/README.md`](test-cases/README.md)。

## 许可证

本仓采用`Apache-2.0`许可证。
