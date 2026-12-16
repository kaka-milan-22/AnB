# ADR 002 · 保留独立的身份认证和操作授权

2026-12-16 · CryptoKit UX rc2 · 已采纳 · 兼容 v4.0.0-rc.1 Bob

## 决策

每条命令建立新 TLS 1.3 连接。TLS Key 在握手时证明 Human 身份，提示「验证身份以连接 AnB」或 “Authenticate to connect to AnB”。普通 status、list、has、metadata 到此为止。敏感操作还需审阅 Bob Challenge，明确点击或通过键盘选择批准，再由 Approval Key 使用新的 LAContext 签名。以创建为例，第二次提示「批准创建密钥 dev.human-test」。这是应用提交的 localizedReason，系统最终文案、截断和重试由 macOS 决定。注册时独立的 CSR 签名不计入普通调用。

两把 P-256 密钥仍在 Secure Enclave 中生成，使用 privateKeyUsage、biometryCurrentSet 和 WhenPasscodeSetThisDeviceOnly。每次签名新建并 invalidate LAContext，复用时长为零，不提供密码 fallback。Agent 仍使用其证书和原 Policy。无代理、会话池、授权缓存或新增 RPC。

## 为什么暂缓一次 Touch ID

| 方案 | 可实现性与收益 | 当前拒绝原因 |
|---|---|---|
| A 受限 mTLS | 若另设只可申请挑战的 channel，理论上可只在确认时触摸 | 当前 Human mTLS 已有查询权限。免触摸 TLS Key 会让能取得同 UID 封装的进程尝试 Human 查询。现有 Bob 无此受限身份，客户端自限无法验证隔离。 |
| B 短期复用 | 连续请求有机会摊薄握手次数，首次连接仍需验证 | Bob Session 一次只处理一个请求，禁用 tickets。跨 CLI 进程复用需要新的持有者和 IPC 边界，必须解决同 UID 访问、锁屏、撤销和过期。 |
| C 复用 LAContext | 可能减少提示，但无可依赖的跨两把密钥独立授权保证 | Apple 的 reuse duration 涉及设备解锁后的认证复用。共享已验证 context 无法证明用户在看到 Challenge 后独立确认。未做跨密钥硬件实验。 |

未来只有在服务端可强制限制认证能力，且独立审阅与授权、跨进程隔离、撤销和失败路径均经验证后再考虑。参考 [Apple LAContext](https://developer.apple.com/documentation/localauthentication/lacontext/touchidauthenticationallowablereuseduration)、[biometryCurrentSet](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset)、[HIG](https://developer.apple.com/design/human-interface-guidelines/alerts)、[Go TLS](https://pkg.go.dev/crypto/tls#Config)。

## 数据流与边界

Alice 验证证书、TLS exporter、请求 hash、操作、Key、Namespace、目标及时间，向 Provider 传递结构化 Challenge。Provider 直接由同一对象计算现有 domain-separated canonical SHA-256。Swift 仅接收 Challenge，用同一不可变模型生成窗口和第二次认证理由。Exec 的 Repo、凭据 Key 和代理请求人由已认证 Bob 提供。rc.1 仅支持 github-read。模板和批量导入的值只参与摘要。窗口不接收 Request.Value、Values 或 Response.Plaintext。命令行与文件名本身属于可见目标，禁止在路径、Key 名或 argv 中放 Secret。

按钮单次决议，超时后只能关闭。签名前后均校验截止时间，Bob 仍独立校验签名、256-bit Nonce、Instance、Channel、Snapshot、Revision、证书和撤销状态，并原子消费。若系统生物识别窗口已打开，超时不保证立刻关闭系统窗口，晚到签名会被丢弃。不同进程仍可各自发起不同请求，逐一核对，禁止批准意外弹窗。

has 收到 operation refused 时仅在本地补充歧义说明，保留原文，不查询其他资源。明确 denied、过期、网络不可用和 OUTCOME_UNKNOWN 分开处理。签名调用仅在系统返回可识别的 userCancel 时报告 Touch ID 取消，其他失败统一拒绝。出现 OUTCOME_UNKNOWN 时先由操作员核对结果，禁止自动重试。

此 ad-hoc 客户端无法证明提示来源可信。相同 UID 仍可能触发提示、仿造 UI、复制设备封装或替换未保护的程序。摘要不能验证用户心中预期的值。不能依赖截图保护或 UID 区分所有 Agent。保持管理员安装、独立登记、Bob 配置保护及隔离控制台边界。绝不因 UI 便利而把共享账号变为 isolated_console。
