# Terminal reveal · Wire 401

## 行为与边界

普通 `alice get KEY` 只读取 Metadata。`alice get --reveal KEY` 和 `alice get KEY --reveal` 使用同一个请求。alice-signer 在加载 Profile 前固定 stdout 的 close-on-exec 副本，要求 stdin、stdout、stderr 与该副本均为同一前台 TTY，检查读写方向和 foreground process group。请求前、确认前、签名前、输出前复查。只有 Bob 成功验证单次 Proof 并返回匹配 Identity 的结果，才向固定的文件描述符写一次。若目标在审批后改变，丢弃结果。写入中断可能已显示部分内容，不重试。无明文窗口、Clipboard 或其他输出模式。

可打印 Unicode 原样显示。控制字符、格式控制符、无效 UTF-8 按原字节转义为 `\xhh`，例如换行为 `\x0a`、ESC 为 `\x1b`。字面量反斜杠后紧跟 x 和两位 hex 时，反斜杠显示为 `\x5c`。去掉末尾唯一的显示换行并从左到右单次解码即可还原字节。清理受控的明文和输出 byte buffer，无法保证 Go string、JSON、TLS、OS 内部副本或终端历史被清除。

TTY 检查不能识别操作者，Agent-controlled PTY 可以读取所有已批准输出。Touch ID 证明用户参与了授权，不能单独证明调用者是 Human。只批准本人主动发起、已核对 Operation、Key、Environment 和 Destination 的请求。终端 scrollback、Terminal Recording、Screen Sharing、截图均可能留存值。不要在不可信或录制中的终端批准 reveal。

## 兼容性

沿用 Wire 401 和 Policy 401。新 Alice 显式发送现有 target 字段 Interactive Terminal，签名同时覆盖 Target 与请求摘要。新 Bob 仅对该目标使用新增的可选响应字段 reveal_bytes，通过 mTLS 内的 JSON base64 保留任意原始字节。此字段与明文同等敏感。旧 Alice 请求没有 Target，新 Bob 保留原有 display Challenge 和旧响应格式。旧 Bob 不接受带此 Target 的请求，新 Alice 也拒绝旧 Challenge 或旧明文响应。禁止自动重试或降级。先升级 Bob，再升级 Alice。

已通过证书、Policy 和限流检查后，Bob 才报告目标错误。reveal、delete、overwrite 的缺失检查在 Challenge 前执行，提交仍校验签名、Nonce、时限、Channel、Policy revision、Vault Snapshot 与目标状态。create 的冲突检查在写锁内。has 和 metadata 在已授权的 Vault 快照中确认缺失时也返回 KEY_NOT_FOUND。旧 signer 会丢失这两个操作的具体分类，详见 [兼容性](cli-messages.md)。沿用 error 字段，支持 KEY_NOT_FOUND、KEY_ALREADY_EXISTS、EXECUTOR_NOT_ALLOWED、VAULT_UNAVAILABLE、APPROVAL_EXPIRED。旧客户端可按通用拒绝处理。Alice 只从已校验请求添加名称，不据 operation refused 推断原因。审批取消、认证失败、拒绝、限流及 OUTCOME_UNKNOWN 分开处理。写入结果不确定时先独立核对状态。

## 当前部署

按 [独立 signer 升级指南](signer.md) 部署。CLI 不接收 reveal_bytes。旧 Bob 的不兼容行为仍然适用。
