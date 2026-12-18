# ADR 002 · 单次确认与签名

一次请求使用一条新 mTLS 连接。TLS Key 仅 privateKeyUsage，禁止交互。Bob 在锁内确认 pin、操作、速率和隔离条件，生成随机 Instance、ID、Nonce 与 TLS exporter，登记待使用 nonce。Challenge 还包括 wire 版本、双方 Identity、证书指纹、Operation、Key 集合及 namespace、目标、规范化参数摘要、Vault 原始快照摘要、Policy revision、签发与过期时间。快照包含密文和 Epoch。参数摘要仅在该审批会话使用，不进入 Metadata、Audit 或日志。

alice-signer 对照本地请求、证书与连接验证 Challenge。原生窗口和签名共用同一份结构，显示具体操作、Key、目标、完整命令及影响。取消、关闭、失焦风险、异常输入和超时均应由操作者拒绝。仅明确确认后调用独立 Approval Key。Swift 每次新建 LAContext，禁用复用、隐藏 fallback，结束后 invalidate。Approval Key 使用 privateKeyUsage 和登记时固定的一项约束。Touch ID 使用 biometryCurrentSet，Device Password 使用 devicePasscode。通用 deviceOwnerAuthentication 仅用于可用性检查。密码模式在签名前后用独立的禁止交互的 context 尝试签署固定测试消息，若可静默完成就拒绝该操作。测试消息与 Bob Challenge 分域，测试签名不返回给调用方。取消、锁定或硬件不可用时不提交有效 Proof。TLS Key 不能替代 Approval Key。

Bob 在提交时重新验证身份、Policy、时限、Nonce、Channel、绑定字段、快照与 P-256 签名，并消费 pending 记录。连接断开、进程重启或 revision 变更使待审批请求失效。新 wire 使用独立 exporter 和签名域。exec 永远不产生 Challenge，alice-signer 也拒绝对 exec 签名。

终端 reveal 使用既有 Target 和参数摘要绑定 Interactive Terminal。Environment 是 alice-signer 根据已选受保护 Profile 添加的本地显示信息，Bob 验证实际证书和 TLS Channel。旧 display 的签名不得转换为终端授权。仅对已通过授权和限流的 operator，在发起审批前检查目标是否存在；该检查不替代提交时的快照与状态复核。见 [兼容性与 Rollback](terminal-reveal.md)。
