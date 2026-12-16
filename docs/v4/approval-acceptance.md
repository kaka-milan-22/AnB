# CryptoKit UX rc2 · 人工验收

以下由本人在已登录 GUI 的本机 Terminal 中执行。先独立核对构建来源、commit 和 SHA256。校验文件与二进制同目录时，只能发现意外损坏。此构建为 ad-hoc，禁止用于生产。不要把密码、私钥、封装或 Secret 发给 Agent。

## 1 · 并行运行与回滚

```sh
cd ~/work/doc/AnB-CryptoKit-UX-rc2
shasum -a 256 -c SHA256SUMS
codesign --verify --strict ./alice-cryptokit
./alice-cryptokit version
open preview/create.png preview/delete.png preview/details.png
```

无需安装 UI 插件或修改 PATH。只从当前目录用显式路径调用。回滚时关闭工具，回到原来的 v4 测试客户端。现有 Alice、Bob、镜像、配置、证书及 Policy 无需恢复。不要切换到 PATH 中的 v3。构建版本显示 Go VCS pseudo-version，rc2 为本地 UX 测试标识。

## 2 · 临时 CA 和 Vault 上的真实硬件

```sh
cd ~/work/doc/AnB-CryptoKit-UX-rc2
./cryptokit-smoke --ux
```

仅同意测试标签 anb-local-test 和 dev.cryptokit-test。工具临时生成两把硬件密钥和软件 CA。首次 CSR 需要单独触摸。临时 Bob 位于随机 loopback 端口，Revision 1，不连接 Docker。以下按正常无重试情况计数，系统 UI 可能附加进程名或缩短理由。

| 顺序 | 预期 |
|---|---|
| 创建 | 第一次「验证身份以连接 AnB」。检查 Key、请求者、目标、有效期和技术详情。点击批准后第二次「批准创建密钥 dev.cryptokit-test」。 |
| status、list、metadata | 各一次 TLS 身份认证，无审批窗口。 |
| overwrite | 身份认证后观察覆盖警告，第二次提示批准覆盖指定 Key。 |
| reveal | 身份认证后观察明文提示，第二次提示批准查看指定 Key。工具仅对合成值做内存比较，不打印。 |
| delete | 身份认证后观察危险提示，第二次提示批准删除指定 Key。最终验证记录已移除。 |

分别用系统简体中文与英语偏好复测。英文第一次应为 Authenticate to connect to AnB。检查深浅外观、Retina、VoiceOver、Tab 和 Shift-Tab 焦点、Space 触发选中按钮，Return 及小键盘 Enter 不得直接同意。必要时在系统设置中打开键盘导航。展开详情应能滚动查看完整摘要，倒计时持续变化。

## 3 · 拒绝与边界

每个分支都重新执行一次下方命令。每轮生成独立临时身份，按提示核对 CSR 后进入创建流程。

```sh
./cryptokit-smoke
echo $?
```

在审批窗口分别测试取消、Esc、红色关闭按钮，均应非零退出且无第二次认证。等待 90 秒至过期，按钮应禁用并提示重新发起，关闭后返回过期。连续点击批准只允许一次签名和一次提交。分别在 TLS 和 Approval 提示中取消。单次未识别指纹时系统可能重试，取消即可，不要故意触发设备锁定。系统若未提供明确取消原因，客户端统一报告认证失败。创建调用失败应看到 Verified synthetic key absent。遇到 OUTCOME_UNKNOWN 时先核实结果，勿自动重试。

窗口显示时用 Control-Command-Q 锁屏，保持超过 90 秒，解锁后禁止提交。另一次在 Touch ID 提示期间锁屏，确认不能后台授权或密码替代。系统解锁可能需要登录密码，该流程独立于 AnB。若出现无确认提交、过期提交或提示目标不符，立即停止验收。

## 4 · 重启后持久性与已有测试 Profile

临时 smoke 在退出后删除状态，不能证明跨重启持久性。仅当你已独立确认受保护的 **Profile 名**、指向 127.0.0.1:18443 的测试服务以及 Identity kaka 后，才本人执行以下命令。Profile 必须为 human 或 human-*，并非 Identity 字段。示例中的 human 请替换为登记时的名称。

```sh
cd ~/work/doc/AnB-CryptoKit-UX-rc2
P=human
./alice-cryptokit --profile "$P" status
```

核对 human、kaka、Revision 2 及证书 fingerprint。仅在计划内重启 Mac 后，等待原测试服务按既有流程恢复，再执行上述同一组命令并对比 fingerprint。服务未解锁或配置不符时停止。此步骤验证原 TLS Key 的可用性。验证 Approval Key 需要本人另行许可一次已有测试服务的合成写入。以下可选命令会创建新测试记录，勿用于生产或重复运行。

```sh
K="dev.human-ux-$(date +%s)"
./alice-cryptokit --profile "$P" set "$K" --generate
./alice-cryptokit --profile "$P" has "$K"
```

验证写入和查询结果，保持原登记不变。若不希望更改测试服务数据则跳过此项，Approval Key 跨重启仍属未验收。不要更改指纹注册、撤销证书、重新登记、替换现有封装或调整 Policy 来修复失败。
