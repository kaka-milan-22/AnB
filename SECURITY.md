# AnB v5 · Threat Model 与 Security Boundaries

## 同一 UID

假定其他进程可以任选命令参数、环境、PTY 和客户端实现。Bob 不信任调用者自报身份。任何能调用 Alice 的同 UID 进程都能查看全局 Metadata、执行普通新增、消耗共享配额和调用 Allowlist 中的 Executor。日志只能指向已注册的 Identity，无法归因到个人或具体程序。Alice 是唯一受支持的入口，mTLS 本身不能证明进程名。

Metadata 包含名称、有效时间戳、长度、估算强度和 Key Epoch。audit 是脱敏的库存检查，返回弱项、缺失 Metadata 和过期 Epoch 提示。不会下发 Bob 原始审计日志、Desc、密文、明文或值摘要。名称和长度仍可泄露业务关系与口令特征，禁止把 Secret 写入 Key、命令参数、路径或 ID。默认关闭 log_keys。禁止记录请求体、签名输入、Authorization header、响应体或开启敏感调试转储。

## 新增与投毒

只接受规范小写 ASCII Key。未限定名称归入 default，显式 default 前缀在 create 上被拒绝。系统 namespace 与所有已登记 Executor Key 保留。Bob 在授权锁内检查存在性和配额，通过 vault.lock、文件 revision 比较和原子替换提交。失败不自动重试。普通新增仍有名称抢占与拒绝服务风险，删除后原名也可能被抢占。不要把未知来源的新值直接提升为受信凭据。先登记 Executor 保留名称，核实已有项的来源，必要时用已确认的 overwrite 替换，空缺项用已确认的 import 初始化。移除映射前在上游吊销旧凭据。监控容量和 rate limit，防止业务写入耗尽空间。

## 可信计算边界

Bob 必须在受保护的服务账户或独立主机上运行。管理员控制容器引擎、卷、程序、网络出口、DNS、TLS roots、日志、备份和离线 CA。能控制 Docker socket 的进程可以绕过容器内授权，个人电脑上的 Docker 本身不提供这种隔离。macOS 服务要求指定不同的 --workstation-uid。检查目录所有权、ACL、服务定义和调试权限。禁止把 CA 私钥放进服务目录。保留独立最新 revision、吊销集合和加密快照摘要，防范整机回滚。

### signer 与不可信 CLI

即使直接调用 signer 也只能提交白名单中的业务请求。IPC 没有签名、解密、密钥导出、指定 TLS 对端或自定义确认文案接口。只有独立的 enrollment 流程允许提供新 CA 和地址，生成待核验的新材料，不能修改受保护 Profile。攻击者可抢占请求、消耗资源、伪造 CLI 输出或诱导审批。可信判断依赖 signer 自行加载的安装材料、原生窗口与 Bob 验证。CLI 接触用户主动输入的新值、文件及导入数据，需要保护其完整性。签名者无法保护用户主动交给不可信 CLI 的输入。

CLI 及 signer 复查固定路径、父目录、ACL、root 所有权、签名标识、Hardened Runtime 和独立 SHA-256 pin。禁止信任来自普通用户目录的安装脚本或清单。客户端退出会终止 signer，已提交的写入不能撤销。详见 [IPC 与升级边界](docs/signer.md)。

### 本地 ACL 构建的安全边界

`cryptokit-local-acl` 只用于受信的个人 Mac。该构建使用 Hardened Runtime 和 file-based Keychain 的 trusted application ACL，依赖已登录用户保护 Keychain 和拒绝意外的授权请求。系统允许用户修改 ACL，其他程序也可能主动请求访问。ad-hoc 签名不证明发布者身份。部分 SecKeychain API 已 deprecated，未来系统升级需重新验收。本次本地 signer 仅支持 cryptokit-local-acl，禁止其他 backend fallback 或将 sealed state 写入普通文件。参见 [Apple TN3137](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains)。

TLS 1.3 使用 X25519MLKEM768，CA 与 Bob 使用 ML-DSA-65。alice-signer 使用两把独立 P-256 Key，客户端签名没有 post-quantum 安全性。CSR 和签名只能证明持钥，无法远程证明 Secure Enclave 来源、ACL、实际认证方式或屏幕内容。Administrator 必须见证生成和核对 pin。本地 signer 要求 Hardened Runtime、有效的固定签名与不可调试的二进制文件。Data Protection Keychain 属于另一部署方案，需要独立的签名链和专属 group。禁止同组共享、过宽 entitlement、未授权 Accessibility、屏幕捕获和调试。只批准本人刚发起且内容相符的窗口。恶意 UI、已失陷的 OS、管理员或获授权后接收明文的进程超出本协议防护范围。

isolated_console 是 Administrator 对部署环境的声明，Bob 无法远程证明隔离。在共享工作站保持 false。导出和本地进程会把明文送入指定文件或进程，确认后路径替换、目标程序行为及终端记录仍须通过独立受控环境约束。GitHub Executor 仅向预定 GitHub API 发送凭据，信任该上游和服务端 TLS 根。外部请求一旦发出，撤销无法收回，成功与否本身可被观察。

## Terminal reveal

TTY 检查限制管道、重定向和输出目标切换。任何同 UID 进程均可创建和读取 PTY。Touch ID 或 Device Password 证明用户参与认证，不能证明调用者是 Human。只批准本人刚发起且已核对 Key、Environment、Destination 的请求。Agent-controlled PTY、scrollback、Terminal Recording、Screen Sharing 和截屏均可能保存已显示的值。签名覆盖输出方式，无法证明终端由谁控制。详见 [terminal reveal](docs/terminal-reveal.md)。
