# One-shot Windows service · Windows 一次性服务

**Optional trial, off by default.** One administrator authorizes one local user to start a 3-second sample of one owned process instance. No scheduler, command endpoint, automatic start or retry.

**可选试用，默认不安装。** 管理员指定本机用户和一个项目自有进程实例。该用户只能触发一次 3 秒性能采样、查询状态和读取结果。没有调度器、命令入口、自动启动或重试。

## 1. Prepare · 准备

Use Windows x64, PowerShell 7.3+ and a standard, admin-controlled Program Files on the fixed NTFS system drive. Build from the source root as an ordinary user. These commands never register a service.

使用 Windows x64、PowerShell 7.3+ 和系统固定 NTFS 盘上受管理员保护的标准 Program Files。在源码根目录用普通权限执行以下命令，只测试和构建。

```powershell
cargo test --locked --features service --bin tracescalpel-service
cargo build --release --locked --features service --bin tracescalpel-service --bin tracescalpel
```

Verify scripts, image digest, fixture ownership and authorization, and the designated local user's SID and effective permissions. Choose a standard account. The script checks for an enabled local account. It cannot remove existing group privileges or establish ownership from a PID alone.

管理员须独立核对脚本、服务文件的可信摘要、自有测试进程的身份与授权、本机普通用户的 SID 及实际权限。脚本检查本机账户是否启用，无法消除已有组权限，也无法只凭 PID 证明进程归属。

## 2. Provision once · 管理员按次配置

From a trusted administrator shell at the source root, supply verified values. In the separate service ZIP use `./service/Provision.ps1`, `./tracescalpel-service.exe` and `./service/Remove.ps1`. The reader is in the regular ZIP. Keep the provision ID and private directory for removal and audit. Give the reader the result path and service name.

从受信任的管理员终端，在源码根目录输入已核验的值。独立服务包中两个脚本在 `service` 子目录，服务程序在包根目录。读回程序使用普通包。保留配置 ID 和私有目录用于移除与审计，向指定用户交付结果路径和服务名。

```powershell
$fixture = Get-Process -Id ([int](Read-Host 'Owned running fixture PID'))
$readerSid = (Get-LocalUser -Name (Read-Host 'Designated local standard user')).SID
$digest = Read-Host 'Independently verified service SHA-256'
$job = ./release/service/Provision.ps1 -Provision `
    -ServiceExe ./target/release/tracescalpel-service.exe -TrustedSha256 $digest `
    -TargetPid $fixture.Id -CreationFiletime $fixture.StartTime.ToFileTimeUtc().ToString() `
    -ReaderSid $readerSid
$job
```

The script stages a fresh protected directory, verifies the copied image, pins PID and decimal creation FILETIME, creates a disabled service and checks its access descriptor before switching to manual start. A name collision never replaces an existing service. On failure inspect the installation and SCM state. Never reuse the directory or reset its claim.

脚本创建新的受保护目录，校验复制后的二进制，固定 PID 和十进制创建 FILETIME。服务初始为禁用，应用权限限制并核对访问描述符后才切换为手动启动。同名服务不会被覆盖。配置失败时先检查对应目录与 SCM 注册状态，勿复用目录或重置额度。

## 3. Start locally and verify · 普通用户在本机启动并核验

Use the authorized account. Start **once without arguments**. Exercise the fixture during the short window. Repeat only the query until STOPPED. RUNNING does not establish ETW readiness. Check both exit codes before using the ordinary reader.

使用获授权账户。**只启动一次，不附带参数**，在短窗内操作自有测试程序。仅重复查询，直到 STOPPED。RUNNING 只代表服务已启动，ETW 就绪时间以实际回执为准。核对两个退出码后，从普通读回程序所在目录核验。

```powershell
sc.exe start TraceScalpelOneShot
sc.exe query TraceScalpelOneShot
```

```powershell
# After STOPPED with both codes zero / 服务已停止且两个退出码均为零
$env:TRACESCALPEL_EVIDENCE_DIR = Join-Path (Read-Host 'ResultRoot') 'Evidence'
$seals = @(Get-ChildItem -LiteralPath $env:TRACESCALPEL_EVIDENCE_DIR -Directory)
if ($seals.Count -ne 1) { throw 'Expected exactly one seal' }
@{jsonrpc='2.0'; id=1; method='camera.verify_capture'; params=@{capture_id=$seals[0].Name}} |
    ConvertTo-Json -Compress | ./tracescalpel.exe
```

Inspect integrity, coverage, loss counters and process status before [querying events](AGENT-API.en.md). An absent TCP or UDP kind can make coverage partial. The kernel session sees system-wide network events. Only selected TCP/UDP metadata is retained, at most 256 rows in memory, with a segments index. No packet payload is requested. Treat identifiers, timing and network metadata as sensitive. Initialization and sealing can extend elapsed time beyond three seconds.

[查询事件](AGENT-API.en.md)前，请核对完整性、覆盖、丢失计数和进程状态。TCP 或 UDP 任一类未观测到时，覆盖可能不完整。内核会话可见全机网络事件，仅保留目标 TCP/UDP 元数据，使用内存缓冲，最多 256 行，以 segments 建索引。无需报文内容。标识符、时间和网络元数据均需保密。启动和封存会增加总耗时。

## 4. Audit and remove · 审计与移除

The private directory holds `provision.json`, `policy.json`, a create-once `claim.json` and a final `outcome.json`. A claim consumes the grant before argument or policy validation. A missing or incomplete outcome after a claim means unknown completion. Check SCM status and the Windows System log. The designated SID identifies the grant. It does not prove who started the service.

私有目录保存授权、策略、独占领取和最终审计记录。服务在检查参数和策略前即消耗额度。已领取但缺少完整结果时，应标记为完成状态未知，可能发生中断或存储故障。结合 SCM 状态和 Windows 系统日志检查。指定 SID 表示授权对象，不能证明实际启动者身份。

| SCM service code | Meaning · 含义 |
| --- | --- |
| 0 | Sealed on successful completion · 正常完成时已封存 |
| 1 / 2 | Status reporting failure / panic · 状态报告失败或异常 |
| 10 | Already claimed or unavailable · 已领取或无法领取 |
| 11 / 12 / 13 | Extra arguments / invalid policy / output conflict · 附加参数、策略无效或输出冲突 |
| 14 / 15 | Recording or sealing failure / audit write failure · 采集封存失败或审计写入失败 |

Remove from the administrator shell when finished or revoking an unused grant. Removal checks the registered image, disables further starts and unregisters a stopped service. If running, wait and run removal again. **Files and read grants remain.** Handle retention, access revocation and cleanup under the owner's policy.

完成后或撤销未用授权时，由管理员执行。脚本匹配注册的完整程序路径、禁用后续启动，并注销已停止的服务。若仍在运行，等待结束后再次执行。**文件与既有读取权限保留**，由所有者按保留策略撤销访问并清理。

```powershell
./release/service/Remove.ps1 -Remove -ProvisionId $job.ProvisionId
```

## Trust boundary · 信任边界

- A dedicated LocalSystem process retains only SeChangeNotifyPrivilege and SeSystemProfilePrivilege via [SCM required privileges](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_required_privileges_infow). LocalSystem remains powerful through its identity. Protect the parent directory, scripts, image, account, registration and machine. Administrators and SYSTEM are trusted.
- 服务以独立 LocalSystem 进程运行，仅列入上述两项特权。该身份本身仍有高权限。信任管理员和 SYSTEM，须保护父目录、脚本、程序、账户、服务注册和主机。
- [Service rights](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) for the designated SID are start and query status (0x14). The NETWORK SID is denied on service and files. This does not exclude interactive sessions such as RDP, restrict outbound traffic, or prevent repeated launches that fail the claim. Revoke promptly. Readers can copy results or interfere through read locks.
- 指定 SID 仅获服务启动和查询状态权限。服务与文件均拒绝 NETWORK 身份，仍需单独管理远程交互登录、出站网络、重复空启动和读锁干扰。读者可复制结果，应及时撤销授权。
- Offline tests use a fake recorder. The disposable CI control in the repository (`validation/service_control.ps1`) targets only its own process and uses an ephemeral standard local account for start, status, digest readback and private audit denial. An administrator also checks the ACLs, UDP metadata and replay refusal. The test removes the account on exit. Site policies still need independent qualification.
- 离线测试使用模拟录制。临时 CI 仅选择自身进程，用临时普通本地账户验证启动、查询状态、读回摘要及私有审计拒绝，管理员核验权限描述符、UDP 元数据和重复领取拒绝。测试结束移除临时账户。实际工作站的策略仍需单独验收。
