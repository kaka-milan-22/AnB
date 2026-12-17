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

本工作区 v4 backup / restore 直接处理加密快照，不要求 Bob Master Password。age 身份与归档口令独立。恢复后的 Bob 启动仍走统一提示。

## 隔离回归

```sh
ANB_TEST_IMAGE=anb-bob:wire401-log-b7e8005e go test -count=1 -v -tags anb_docker_test -run '^TestBobLoggingDocker$' ./internal/access
```

仅使用可信本地 Linux arm64 Image。测试新建临时容器、匿名 Volume、临时 CA 和合成 Vault，随机绑定 loopback 端口。通过 PTY 执行 docker start -ai。依次验证默认、debug、warn 和 error。只清理测试自身的资源。

## 生产切换参考

以下为人工维护窗口命令，未自动执行。先核验加密备份、旧 Image 和现有部署配置。优先使用原有部署定义，仅替换 Image。下面的独立 Docker 示例适用于单一 local Volume 挂载 /state、独立 Docker network、宿主 127.0.0.1:8443、交互解锁、无自动重启、无自动移除的容器。需要沿用现有 CPU、内存、PID、ulimit、日志驱动及其他安全约束。若实际配置不同，先在原有部署定义中保留这些参数，不能直接套用下例。不要复制含凭据的环境变量。

```sh
name=anb-bob
new="${VERIFIED_IMAGE_ID:?}"
docker image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}}' "$new"
docker inspect --format '{{.Image}} {{.HostConfig.NetworkMode}} {{.HostConfig.AutoRemove}} {{.HostConfig.RestartPolicy.Name}} {{.HostConfig.PortBindings}} {{range .Mounts}}{{.Type}} {{.Name}} {{.Destination}} {{end}}' "$name"
```

核对后，在同一个终端执行。使用原始 Docker CMD，默认 info，保持热备脚本可识别的参数。下列命令先创建不运行的新容器，成功后再停旧实例，绝不让两个 Bob 同时写入。

```sh
volume=$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/state"}}{{.Name}}{{end}}{{end}}' "$name")
network=$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$name")
docker volume inspect --format '{{.Name}} {{.Driver}}' "${volume:?}" &&
docker network inspect --format '{{.Name}}' "${network:?}" &&
docker create -it --pull=never --name "$name-next" --restart=no \
  --network "$network" -p 127.0.0.1:8443:8443 \
  --read-only --cap-drop ALL --security-opt no-new-privileges --ulimit core=0 \
  --mount "type=volume,src=$volume,dst=/state,volume-nocopy" "$new" &&
docker stop "$name" &&
docker rename "$name" "$name-previous" &&
docker rename "$name-next" "$name" &&
docker start -ai "$name"
```

输入密码，看到 SERVING 后用 Ctrl+P、Ctrl+Q detach。检查正常 mTLS status、ALLOW 和日志。维护窗口内暂停备份调度，切换后将热备任务的 ANB_V4_BACKUP_IMAGE 显式设置为新 Image ID。现有脚本校验启动参数，因此不要额外传 --log-level info。若使用另有 Image pin 的启动器，须按其维护流程核对更新。验证后再恢复备份。

## Rollback

若新容器尚未接管名称，原容器已停止但仍用原名，直接 docker start -ai 原名。如果原容器已改名、原名空闲，先将 previous 改回原名再启动。完整切换后，执行以下命令。新容器若已退出则跳过 stop。保留新容器供排查，不删除 Volume，不回退 Vault 或 Policy。

```sh
name=anb-bob
docker stop "$name" &&
docker rename "$name" "$name-failed" &&
docker rename "$name-previous" "$name" &&
docker start -ai "$name"
```

恢复原先的备份与启动器 Image pin，重新核验服务状态和审计。整个变更不需要更换 Alice、证书、Policy 或 Vault。
