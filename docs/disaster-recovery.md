# AnB 整机灾备手册

适用 Apple Silicon Mac、AnB v5.1.0、alice-signer 1.1.0、Wire / Policy 401、IPC 1。目标是用原 Vault 和离线 CA 恢复服务，在新 Mac 上更换两把硬件 Key，并吊销旧设备的 operator。原电脑无需开机。

## 在没有 Touch ID 的 Mac mini 上恢复

无 Touch ID 的 Apple Silicon Mac mini 需要包含 signer 1.1.0 的新版 Darwin 工具包。v5.1.0 工具包可恢复 v5.0.5 完整备份。Device Password 尚待 Mac mini 实机验证，请先在独立设备上演练。

在第 3 步新 Mac 正式恢复时，仅执行一次 recover。要从 Touch ID 换为 Device Password，使用下面的命令替代默认命令。

```bash
"$DR" recover --approval-mode device-password --sha256 "$SHA" --checkpoint "$CHECKPOINT"
```

省略该参数时沿用备份中的模式，旧 Profile 默认 Touch ID。只有 recover 接受该参数。安装前检查硬件能力，生成新 Key 时核对 Approval mode，在 macOS 系统窗口完成登录密码认证。核对公钥、独立签发和吊销旧身份的流程保持不变。恢复后用 `alice doctor` 核实模式，再按[验收流程](acceptance.md)测试。

## 现在就做的准备

请把恢复工具包和对应 SHA-256 存到原电脑以外的可信介质。工具包包含本手册、脚本和固定版本的 macOS Release，不含 Vault、age 私钥、Master Password 或 CA 私钥。

| 需要单独保管 | 丢失后的影响 |
|---|---|
| 历代 age identity 及其口令，若单独加密 Offline CA 还要对应 identity | 无法解开外层或相应内层归档。recipient 公钥不能替代 identity |
| Bob Master Password 和离线管理员口令（如果不同） | 无法解锁数据或完成签发、Policy 安装 |
| 独立的 Google 登录和 2FA 恢复方式 | 无法下载。仅在另有完整密文副本时可用本地文件恢复 |
| 每次成功上传的外层 SHA-256、最新 Policy checkpoint、revision、CA 指纹和恢复包 SHA-256 | 缺乏独立的完整性及防回滚依据。不要只信任远端文件名 |
| 未依赖本机的工具包副本 | 无法从裸机直接使用本流程 |

当前备份策略只在 Google Drive 保留 10 套。Drive 账户永久不可用且无其他副本时，现有策略无法恢复。任何脚本都不能找回已丢失的解密私钥或口令。建议把 age 私钥和口令分开保管，避免全部只存在 AnB 内。

每次执行 `./scripts/vault.sh backup-all` 后，独立记录输出中 `Verified remote SHA-256` 文件名的末尾 64 位和 `policy revision=… checkpoint=…`。同一 Policy 下多次备份可共享 checkpoint，Vault 内容和外层摘要仍会变化。以最新已验证且未过期的完整快照为准。失窃时先隔离旧主机，撤销其 Google 会话，并轮换可能暴露的外部凭据。新 Bob 的吊销列表无法停止旧机器独立运行的 Bob。

## 1. 裸机准备

使用本人管理的新 Apple Silicon Mac，启用 FileVault。选择 Touch ID 时需设置本人指纹，选择 Device Password 时需设置本机账户登录密码。安装 Command Line Tools、Homebrew 和 OrbStack，打开 OrbStack 完成首次初始化。无需完整 Xcode。用官方安装方式安装 [Homebrew](https://brew.sh/) 和 [OrbStack](https://orbstack.dev/)，再在终端检查依赖。

```bash
xcode-select --install                  # 已安装则跳过
eval "$(/opt/homebrew/bin/brew shellenv)"
for t in age rclone uv jq; do command -v "$t" >/dev/null || brew install "$t"; done
uv python install 3.13
age --version                         # 需要支持 age1pq1 的版本，已测 1.4.0
command -v docker codesign openssl
test -x /usr/local/bin/docker
docker --host "unix://$HOME/.orbstack/run/docker.sock" version
rclone config                         # 创建名为 gdrive 的 Google Drive remote
```

在可信介质上核对工具包摘要。将下面的目录和摘要替换为本人独立保管的值。不要从待验证文件本身计算后当作可信值。

```bash
KIT=/Volumes/Recovery/AnB-v5.1.0-darwin-arm64.tar.gz
KIT_SHA='替换为独立记录的恢复包SHA256'
printf '%s  %s\n' "$KIT_SHA" "$KIT" | shasum -a 256 -c - &&
  mkdir -m 700 "$HOME/AnB-DR" &&
  tar --strip-components 1 -xzf "$KIT" -C "$HOME/AnB-DR"
cd "$HOME/AnB-DR"
./scripts/anb-restore.command --help
```

直接使用已核验的 macOS arm64 Release。脚本校验随包分发的 CLI、signer、Bob 和 codec，备份中的旧程序不会执行。支持恢复 v5.0.1、v5.0.2、v5.0.3、v5.0.5 和 v5.1.0 完整备份，Bob 使用快照对应的受信 Image。使用大写字母或下划线前，须先把旧 Bob 升至 v5.0.5。依赖仍需按上文准备。

## 2. 选择并验证快照

在可信交互终端以普通账户运行，不要用 sudo 启动整个工具。以下环境变量只填文件路径。不要在命令行、聊天或日志中输入私钥内容。只用一个 recipient 时不要设置第二个 identity。

```bash
cd "$HOME/AnB-DR"
export ANB_BACKUP_REMOTE='gdrive:Backups'  # 替换为原备份的父目录
export ANB_AGE_IDENTITY=/Volumes/Recovery/age-identity.txt
# 仅当 Offline CA 使用独立 recipient 时设置
# export ANB_OFFLINE_AGE_IDENTITY=/Volumes/Other/ca-identity.txt
DR=./scripts/anb-restore.command
"$DR" list
SHA='替换为本次完整外层归档的64位SHA256'
CHECKPOINT='替换为最新有效Policy的64位checkpoint'
"$DR" verify --sha256 "$SHA" --checkpoint "$CHECKPOINT"
```

读取 `$ANB_BACKUP_REMOTE/AnB-401-full`。不带参数只列出可识别版本。若目录迁移，用 `--remote gdrive:新目录`；若已有独立密文副本，用 `--file /Volumes/Recovery/完整文件.tar.age` 直接读取。后两种参数同样适用于下文所有验证及恢复命令。

`verify` 校验外层密文 SHA-256，完整解密后只解包允许的成员，拒绝路径穿越、链接、重复、缺失及额外文件。检查 SHA256SUMS、每份 age 归档认证、Bob / operator / offline 的官方 codec 校验、CA 一致性、证书与 Policy 的匹配、服务器证书有效性和 localhost SAN。它不创建 Volume，不做 enrollment，不证明 Master Password 可用。外层明文 tar 只含内层密文和清单。解密资料在本机临时处理，日志明文不会打印。

外层 SHA-256、内层 SHA256SUMS 的摘要、Vault SHA-256 和 Policy checkpoint 用途不同，不可互换。快照的 CA 摘要必须与独立记录相同。未知来源的归档即使格式有效也不要恢复。

## 3. 选择一种恢复模式

| 模式 | 写入范围 |
|---|---|
| `list` | 只列远端文件名 |
| `verify` | 临时下载和验证，自动清理临时目录 |
| `restore` | 验证后恢复到新的匿名 quarantine Volume，保持停止。无须替换本机安装 |
| `recover` | 仅用于新 Mac，验证后自行创建新 Volume、安装、轮换并启动。无需先跑 restore |

**隔离演练**。需要 OrbStack。如缺少固定 Bob Image，工具从备份中的 bob-image.tar.age 校验并导入无标签 Image。保留输出的 Volume ID。不要用旧 Policy 启动生产服务。演练结束时只清理明确属于本次演练、没有容器引用且确认不再需要的卷。

```bash
"$DR" restore --sha256 "$SHA" --checkpoint "$CHECKPOINT"
# 仅限演练，填入刚刚输出的匿名 ID，再核对 quarantine 标签和引用
V='本次演练的64位VolumeID'
docker volume inspect -f '{{.Name}} {{index .Labels "anb.restore"}}' "$V"
docker ps -a --filter "volume=$V"
# 确认无引用且无需保留后才手动执行 docker volume rm "$V"
```

**新 Mac 正式恢复**。先确认旧机器已经隔离、8443 空闲、没有同名容器、没有 /Library/AnB。正式命令重新下载并验证快照。若已有安装则立即停止，不覆盖现有目录和 Volume。

```bash
"$DR" recover --sha256 "$SHA" --checkpoint "$CHECKPOINT"
```

1. 核对 CA、最新 checkpoint 和 revision，输入 `RECOVER`。记录新的 Volume ID。按提示输入本机 sudo 密码。恢复工具安装 CLI、signer、部署检查脚本和备份 codec。离线 CA 只写入 root 管理的 `/Library/AnB/production/offline`，不会挂进 Docker。
2. 在原生窗口确认 Bob 为 `127.0.0.1:8443`、server 为 `localhost`、Identity 为 `operator`。关闭窗口前独立记下 TLS SPKI SHA-256、Approval public key、sealed pair SHA-256 三项。分别为 64、130（以 04 开头）、64 位十六进制。窗口内的 CA 摘要也要逐字核对。若未核对，停止签发。
3. 使用新 Mac 的 Secure Enclave 生成新 Dual Key，签发时在 `Bob master password:` 输入离线管理员口令，核对 SPKI 后确认。旧 Profile 和旧 Keychain 项不能迁移到新设备。
4. 新 Policy 使用旧 revision 加一，保留既有吊销记录、Executor、速率和隔离规则，额外吊销旧 leaf 和 TLS SPKI。确认新证书指纹、公钥与 revision 后输入 `ROTATE`。在隔离管理容器里输入 Bob 口令，核对完整 Policy 和摘要，确认一致才输入 `y`。脚本回读 Policy 和 checkpoint 后才允许启动。
5. 输入 Bob Master Password。看到 `SERVING` 后先按 Ctrl+P，再按 Ctrl+Q。不要按 Ctrl+C。等待自动验证 Policy、doctor 和启动状态。新容器名为 `anb-bob-prod`，仅绑定 loopback，重启策略为 no。Volume ID、创建时间和新 pin 记录在 root 保护的 `/Library/AnB/recovery.json` 与 `/Library/AnB/deployment`。

## 4. 验收与重新建立备份

```bash
cd "$HOME/AnB-DR"
A=/Library/AnB/bin/alice
"$A" version
/Library/AnB/bin/alice-signer version
"$A" --profile prod doctor --installation
"$A" --profile prod doctor
"$A" --profile prod policy check
docker exec anb-bob-prod /bob version
./scripts/anb-start.command --check
```

确认 Alice 为 v5.1.0、Bob 版本与受信快照一致、signer 为 1.1.0、IPC 1、Wire 401，operator 证书为新指纹，revision 已增加。不要把旧 Mac 的 pin 填回去。日常可将 `/Library/AnB/bin` 加到 PATH。若继续使用 Codex，先由本人独立复核新指纹和 revision，再同步原有 Skill 的 pin 和最低 revision，保留原有访问范围。

以下仅限本人在可信终端逐条执行，测试专用随机名称。新增和 Metadata 查询不触发审批，覆盖、显示和删除各需要一次独立认证。若新增失败，不得继续覆盖或删除。不要将明文贴到外部系统。

```bash
K="dev.dr-$(uuidgen | tr A-Z a-z)"
"$A" --profile prod set "$K" --generate &&
  "$A" --profile prod get "$K" &&
  "$A" --profile prod set --force "$K" --generate &&
  "$A" --profile prod get --reveal "$K" &&
  "$A" --profile prod rm "$K"
"$A" --profile prod has "$K"        # 预期 key not found，退出码非零
```

重新配置 age 公钥和 Google Drive 后立即备份新 revision。若使用独立 CA recipient，还要设置 ANB_OFFLINE_AGE_RECIPIENT。公钥与 identity 必须配对。目标为 `$ANB_BACKUP_REMOTE/AnB-401-full`，成功上传并回读验证后清理本次临时文件。用新摘要再执行一次 verify，更新独立灾备记录。

```bash
export ANB_AGE_RECIPIENT="$(age-keygen -y "$ANB_AGE_IDENTITY")"
if [[ -n ${ANB_OFFLINE_AGE_IDENTITY:-} ]]; then
  export ANB_OFFLINE_AGE_RECIPIENT="$(age-keygen -y "$ANB_OFFLINE_AGE_IDENTITY")"
fi
./scripts/vault.sh backup-all --check && ./scripts/vault.sh backup-all
```

## 5. 故障处理

| 现象 | 处理 |
|---|---|
| 无法列出 Drive、版本重名、找不到摘要 | 用 rclone 检查账户和目录。核对独立记录，不自动退到旧快照。有完整副本时改用 --file |
| age 解密失败 | 检查匹配的历史 identity 和独立 CA identity。不要提交私钥、尝试绕过认证或删除原归档 |
| 证书异常、CA 或 checkpoint 不一致 | 停止。复核签发记录和最新吊销历史。服务器证书到期需要管理员单独续签。旧客户端证书到期可通过重新登记替换 |
| CLI 或 signer 安装失败 | 检查 CPU 架构、签名、管理员权限及固定版本，不放宽 ACL。不得使用备份中的旧二进制绕过验证 |
| 8443 被占用、已存在 /Library/AnB | 改用 verify 或 restore 演练。正式恢复只在干净设备上执行，禁止为了通过检查直接删除生产目录 |
| 安装中断或未完成签发 | 保存 Volume ID、失败阶段和公开摘要。不要重跑覆盖、删除 Keychain 或启动旧 Policy。可在另一干净系统重做，保留所有已签发证书记录供管理员处理 |
| Policy 安装结果不确定 | 停止写入，检查维护容器退出码、policy.json 和 policy.sha256 一致性。提交状态未知时禁止自动重试。已吊销后只能以更高 revision 修复，不能恢复旧 Policy |
| 已完成切换但启动中断 | 核对 /Library/AnB/deployment 和 recovery.json 后运行 ./scripts/anb-start.command。容器已在运行时使用 --check。禁止两个 Bob 同写一个 Volume |
| 恢复后无法登录旧服务 | 新设备重新授权不会自动轮换第三方凭据。若有泄露风险，逐项在上游服务撤销和重新签发 |

脚本不自动销毁失败现场。保留新卷和维护容器便于核查。恢复完成前禁止写入新业务。正式验收后记录备份时间、有效 revision、CA 指纹、新 operator 指纹、外层摘要、checkpoint 及恢复耗时，不记录口令或业务明文。

## 6. 年度恢复演练

每年至少演练一次，CA、age recipient 或设备变更后再演练一次。在干净的测试系统上确认可独立取得 Release、Google 账户、age identity 和所需口令。依次运行上文的 `verify` 和 `restore`，核对 quarantine 标签，并确认没有运行中的容器挂载该卷。

完整 `recover` 仅在获授权的隔离替代设备或合成测试环境执行。检查 revision 增长、旧凭据吊销以及新备份可验证。记录耗时、快照时间、摘要、故障与清理结果，排除口令、业务明文和私钥。
