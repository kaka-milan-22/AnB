# Bob · TLS 日志与 Master Password

## 运行日志

`bob serve --log-level debug|info|warn|error` 默认 info。选项必须是四个小写值之一。不带参数的 Docker Image 默认执行 `/bob serve --dir /state --addr :8443`。继续向 stderr 输出 JSON Lines，保留 ts、kind、remote 和既有业务字段，增加 level。日志消费者的认证告警需同时匹配 AUTH_FAIL 和 HANDSHAKE_FAIL。

| kind | level | 判定 |
|---|---|---|
| TCP_PROBE | debug | 底层 TCP 实际接收零字节且返回 EOF 或 ECONNRESET |
| SERVING、SHUTDOWN、HANDSHAKE_TOTALS | info | 启动、关闭与正常退出时汇总 |
| HANDSHAKE_FAIL | warn | 部分数据后中断、非法 TLS、版本不兼容、超时、缺少客户端证书或未知错误 |
| AUTH_FAIL | error | 证书无效、过期、CA 不受信任、已吊销、Identity 或 pin 不符、认证依赖不可用 |

握手失败事件带 bytes_received、reason 和该 kind 自进程启动起的累计 count。包装器只计数，不缓存或打印请求字节。无计数的测试 listener 用 -1 表示未知，不能降级。判定不看 IP。Go 1.27 对缺少客户端证书、部分签名错误和版本不兼容未提供公开错误类型，这几种固定诊断使用窄匹配。其他错误使用结构化类型、errors.Is 和 errors.As。未知错误保留 WARN。握手时限 45 秒、最多 16 个并行握手和 64 条活动连接，保持原逻辑。

正常关闭时，在所有连接结束后汇总 tcp_probes、handshake_failures 和 auth_failures。即使不输出逐条 DEBUG，探测仍计数。未进入握手的容量拒绝不在该统计内。进程异常退出不会产生最终汇总。

Security Audit 始终输出。即便设置 error，ALLOW、DENY、POLICY_CHANGE、OUTCOME_UNKNOWN、AUTH_FAIL、缺少客户端证书和安全告警仍保留自身 level。不要在下游仅按 level 丢弃 Audit。日志不输出 TLS 原文、证书原文、密码、私钥或完整错误字符串。

## 密码输入

现有 Envelope 使用 `Bob master password: `，新密码使用 `New Bob master password: `，重复确认使用 `Confirm Bob master password: `。每条提示以一个空格结尾，写到 stderr。输入时不回显字符或星号。Enter 提交，Ctrl+C 取消，Ctrl+D 表示 EOF。取消或错误后恢复 TTY。独立 Administrator 确认仍默认拒绝。原先允许的环境变量与 daemon pipe 路径仍然有效，未给 Administrator 新增非交互路径。轮换时管理授权和现有 Envelope 解锁仍是独立步骤。

Wire 401 的单项归档和还原 直接处理加密快照，不要求 Bob Master Password。age 身份与归档口令独立。恢复后的 Bob 启动仍走统一提示。

## 隔离回归

```sh
ANB_TEST_IMAGE="${VERIFIED_IMAGE_ID:?}" go test -count=1 -v -tags anb_docker_test -run '^TestBobLoggingDocker$' ./internal/access
```

仅使用可信本地 Linux arm64 Image。测试新建临时容器、匿名 Volume、临时 CA 和合成 Vault，随机绑定 loopback 端口。通过 PTY 执行 docker start -ai。依次验证默认、debug、warn 和 error。只清理测试自身的资源。

## 生产维护

标准 OrbStack 部署使用[升级与回滚手册](upgrade.md)。切换后核对部署记录、Image pin、Policy 和备份状态。自定义部署参阅 [Docker 指南](docker.md)，保留原有资源限制、安全选项和唯一写入者。
