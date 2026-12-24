# Windows 证据 MVP

同一程序提供自有负载自报告、进程内私有 ETL、持久化和封存查询。原生 ETL 在 Windows 内置的私有会话记录自有 provider 的 64 条编号标记，停采后从 ETL 回读。传感器范围为此 provider 与进程，系统 IPC、文件、磁盘和网络 provider 的实测归入 [#3](https://github.com/youling/TraceScalpel/issues/3)。[Windows 私有会话](https://learn.microsoft.com/en-us/windows/win32/etw/configuring-and-starting-a-private-logger-session)

```mermaid
flowchart TD
  Fixture["自有文件、管道、回环负载<br/>Owned file, pipe and loopback"] --> JSON["自报告原件<br/>Self-report"]
  Provider["自有 ETW provider<br/>Owned provider"] --> ETL["私有 ETL 原件<br/>Private ETL"]
  ETL --> Decode["回读和校验<br/>Replay and verify"]
  JSON --> Batch["共用证据记录<br/>Common evidence rows"]
  Decode --> Batch
  Batch --> Store["SQLite WAL / 追加段 / redb<br/>SQLite WAL / segments / redb"]
  Store --> Seal["封存清单<br/>Manifest"]
  JSON --> Seal
  ETL --> Seal
  Seal --> Query["验证原件、分页查询<br/>Verify and page results"]
```

## 调用

为可信的本机 Agent 创建一个可写的专用目录。该目录由运行方控制和清理。stdin/stdout 使用逐行 JSON-RPC，既有 `camera.run_fixture` 继续返回即时自报告。

### 采集入口预检

`tracescalpel-capture.exe` 嵌入 Windows `requireAdministrator` 清单。从 Windows Shell 启动时，由系统在进程创建前请求授权；以 Agent 的 stdio 方式调用时，先启动管理员终端或已获授权的宿主，再启动该入口。普通令牌直接使用 CreateProcess 时，Windows 可返回 740。采集入口先检查进程令牌与配置目录，再打开 stdio 服务。系统 provider 的启用和正控 READY 仍在 [#3](https://github.com/youling/TraceScalpel/issues/3) 的实时采集验收内。常规 `tracescalpel.exe` 使用调用者权限提供自有负载及封存查询。 [MSVC UAC 清单](https://learn.microsoft.com/en-us/cpp/build/reference/manifestuac-embeds-uac-information-in-manifest?view=msvc-170)

`camera.inspect_storage` 可在两种入口中只读检查 `TRACESCALPEL_EVIDENCE_DIR` 实际所在卷，返回令牌提升状态、文件系统、可用空间、分配单元及逻辑和物理扇区信息。平台未提供的字段为 null。卷探测在预检与显式查询时执行。

```powershell
cargo build --locked
$evidence = New-Item -ItemType Directory -Force -Path .\target\evidence-example
$env:TRACESCALPEL_EVIDENCE_DIR = $evidence.FullName
$env:TRACESCALPEL_FIXTURE_DIR = $evidence.FullName

$reply = '{"jsonrpc":"2.0","id":1,"method":"camera.record_fixture","params":{"backend":"segments","source":"etw_owned"}}' |
  .\target\debug\tracescalpel.exe | ConvertFrom-Json
$id = $reply.result.capture_id

@{jsonrpc='2.0'; id=2; method='camera.verify_capture'; params=@{capture_id=$id}} |
  ConvertTo-Json -Compress | .\target\debug\tracescalpel.exe

@{jsonrpc='2.0'; id=3; method='camera.query_events'; params=@{capture_id=$id; limit=16}} |
  ConvertTo-Json -Compress | .\target\debug\tracescalpel.exe
```

- `camera.record_fixture` 需要 `backend`，可选值为 `sqlite`、`segments`、`redb`。 `source` 可选 `etw_owned` 或默认的 `fixture_self_report`。原件和索引完成后写封存清单，二者各有 SHA-256。索引采用 SQLite WAL FULL、校验帧同步写或 redb Immediate。私有 ETL 的上限为 1 MiB。
- `camera.verify_capture` 回读封存清单和对应原件、索引、ETW 回执，检查摘要。只读查询可由新的 Agent 进程完成。
- `camera.query_events` 支持进程 ID、半开 QPC 窗和 1 到 128 条的分页，省略时间窗时使用整个已封存窗口。下一页使用返回的 `next_cursor` 和相同的查询条件。游标包含封存快照、窗口和筛选条件绑定的查询身份与继续位置。覆盖状态独立于返回条数，区分 `complete`、`partial` 和 `outside_capture`。这里的 `complete` 指声明的自有来源与捕获窗口。

## 计时与来源

ETL 记录保存 Windows 发出的原始 QPC tick。私有 ETL 起止各做一次 `QPC → GetSystemTimePreciseAsFileTime → QPC` 采样，自报告保存开始锚。锚的 QPC 前后界说明 UTC 读数的采样区间，外部授时偏差仍需单独量测。原始 tick、计数器频率和 UTC 读数以十进制字符串传输。本机时钟、抓包点的时钟和协议字段时间各自有来源与适用范围。 [Windows 高分辨率时间戳](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps) · [TCP 时间戳](https://www.rfc-editor.org/rfc/rfc7323#section-5.4)

## 首轮同源比较

Windows build 26300、ReFS、Rust 1.99.1 release。三个后端各使用 32,768 条记录、每条 96 B 载荷、256 次 128 行持久提交和同一窗口查询序列。计时覆盖后端接口。一次运行的结果如下。

| 后端 | 行/秒 | 批提交 p95 | 查询 p95 | 封存文件 |
| --- | ---: | ---: | ---: | ---: |
| SQLite WAL FULL | 83,980 | 4.47 ms | 0.130 ms | 5.32 MiB |
| 二进制追加段 | 135,816 | 1.08 ms | 0.382 ms | 3.90 MiB |
| redb Immediate | 71,240 | 4.57 ms | 0.091 ms | 8.42 MiB |

这些是本机固定批次的存储结果。原生多源捕获、持续压力、满盘、断电恢复和混合读写另按 [#5](https://github.com/youling/TraceScalpel/issues/5) 测量。

```powershell
cargo test --locked
cargo test --release --locked compare_storage_backends -- --ignored --nocapture
```

## 私有 ETW 开销对照

同一自有 provider 交替关闭和启用 ETL，31 对试验各发 64 条编号事件，回读 1,984/1,984 条，四类丢失计数为零。每条标记的计时含两次 QPC 读取，关闭约 27 ns，启用约 106 ns，配对中位增量约 80 ns。每份 ETL 为 32 KiB，停采并关闭 ETL 的中位数为 309 ms。另用 15 批各 20 万次读取测得本机 QPC 和精确 FILETIME 的批均值中位数约 11 ns 与 16 ns。这些成本来自低负载私有会话和本机计时源。系统 provider 和真实多源高峰的开销由后续同负载对照给出。

```powershell
cargo test --release --locked measure_owned_etw_and_clock_calls -- --ignored --nocapture --test-threads=1
```

## Windows 系统 Provider 正负控

独立 Windows 托管 CI 使用命名系统 ETW 会话记录系统进程与文件事件。测试只对照自有子进程和同轮临时文件，发布汇总、原始 QPC 检查结果和丢失计数。进程来源用事件 ID 和 keyword，文件来源用系统 File I/O 标志。回读时以自有进程与文件身份确认命中。会话使用唯一名称、有限缓冲和有限 ETL，停止时只控制本次创建的会话。原件仅存于临时测试目录。

本实验用封存回放验证命中。实时正控通过后打开用户观察窗口的 READY 验收另列在 [#3](https://github.com/youling/TraceScalpel/issues/3)。 [Windows 系统 Provider](https://learn.microsoft.com/en-us/windows/win32/etw/system-providers) · [Windows 托管 CI 权限](https://docs.github.com/en/actions/reference/runners/github-hosted-runners#administrative-privileges)

## 实时统计摸底

实时统计在独立的 Windows 托管测试机由两个自有正控建立 READY。两秒测量窗内，由同一测试程序创建一个空文件，再分五批打开该文件，每批 64 次。进程启动另有一次配对正控。统计只纳入已归属的进程和文件事件，按来源、事件 ID、opcode 和版本分组，记录事件数、ETW 用户数据字节、单事件最小与最大长度及约 100 ms 的峰值桶。每种已观测事件只读一次 TDH 顶层字段定义。窗外的同身份事件标为未测，聚合器只报告收到的数据。 [TDH 事件元数据](https://learn.microsoft.com/en-us/windows/win32/api/tdh/nf-tdh-tdhgeteventinformation)

实时会话将数据交给内存中的消费者。统计持有有界计数和 schema 字段名，测试报告仅包含汇总与正控回执。ETW 用户数据字节用于判断原始事件体量。总磁盘格式开销、网络线速和业务内容使用各自的独立测量口径。 [ETW 实时消费者](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-processtrace)

### Windows 同窗摸底接口

`tracescalpel-capture.exe --survey` 在管理员令牌下通过 stdio 接收 `camera.survey_idle`。这个模式无需设置证据目录，响应只返回 JSON 统计。`whole_system: true` 明确选择 Windows 系统事件范围。`seconds` 允许 1–120，可指定空进程组或最多两个互斥进程组。每个实例用 PID 和十进制字符串形式的创建 FILETIME 指定。进程启动时间可从 .NET `Process.StartTime.ToFileTimeUtc()` 获得。 [Windows 进程标识与句柄](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/ns-processthreadsapi-process_information)

```json
{"jsonrpc":"2.0","id":1,"method":"camera.survey_idle","params":{"seconds":60,"whole_system":true,"groups":[]}}
```

```mermaid
flowchart TD
    request["明确的整机窗口和进程实例<br/>System window and instances"] --> collect["Windows 实时 ETW 会话<br/>Live Windows ETW"]
    collect --> classify["事件类别与主体标识<br/>Classify by event and owner"]
    classify --> aggregate["整机和进程组计数<br/>System and group counts"]
    request --> identities["固定的进程与初始线程实例<br/>Pin processes and initial threads"]
    identities --> aggregate
    aggregate --> summary["JSON 汇总<br/>JSON summary"]
```

ETW 会话负责原始 QPC 区间、内存缓冲和系统丢失计数。两次 UTC 锚点保留各自的 QPC 夹逼区间，排序和时间桶使用原始 QPC。事件归类使用文档确认的标识和字段。进程组归属使用来源的主体 PID，或使用启动前已核验并留有句柄的发起线程，覆盖率由报告注明。在窗口内新建的线程可能无法通过线程途径归属。整机分开报告来源未分类、主体未解析和已知主体不在目标组的计数。来源数为零时保留 `unobserved`，通过独立正控判断传感器是否可用。 [ETW 事件类别和缓冲配置](https://learn.microsoft.com/en-us/windows/win32/etw/event-trace-properties) · [磁盘发起线程字段](https://learn.microsoft.com/en-us/windows/win32/etw/diskio-typegroup1)

统计量包括供比较的 ETW 事件体字节数、约 100 ms 峰值、事件版本和有限的顶层字段目录。字段值、事件体与路径不进入输出。采集进程的 CPU 时间覆盖实例选择到停止排空，工作集取前后快照，峰值为该进程生命周期峰值。系统 ETW 缓冲另报。进程组覆盖率、采集丢失、文件与磁盘之间的重复观测分别解释，实机规模以 [#10](https://github.com/youling/TraceScalpel/issues/10) 的窗口回执为准。 [Windows 进程内存计数](https://learn.microsoft.com/en-us/windows/win32/api/psapi/ns-psapi-process_memory_counters)

原生启动、停止、排空和关闭各有调用方等候期限。超时返回失败或带有未确认清理状态的部分统计。原生调用和回调状态仍由后台线程持有，且同一进程在清理确认前拒绝再次启动会话。 [ETW 实时消费者关闭](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-closetrace)

`StartTraceW` 拒绝建立会话时，API 返回 `-32011`，在 `error.data.native_failure` 中保留阶段、Win32 错误码和 `window_started: false`。遇到 1450，同一回执附带只读容量快照和各查询的返回码。总量上限来自系统配置查询，枚举统计仅代表调用令牌可见的非私有会话，系统标记计数供诊断。Windows 既可能达到系统日志会话上限，也可能达到总会话上限。实际可用槽位和命中的具体上限仍需独立核实。 [StartTraceW 资源限制](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-starttracew) · [QueryAllTracesW 可见范围](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-queryalltracesw) · [查询类型](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ne-evntrace-trace_query_info_class)

有界目标采集先请求 128 个 16 KiB 缓冲。收到 1450 后可在原启动期限内重试一次，改为初始预留 8 个，最大请求仍为 128 个。选定来源、目标校验和 READY 门槛适用于两次启动。原生错误的 `attempts` 和成功后封存的 `session.start_attempts` 分别记录每次启动请求与实际返回码。实际分配和丢失仍以原生池统计为准。系统 logger 槽位耗尽时，降低缓冲预留也会遇到系统限制。 [ETW 缓冲分配](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_properties)

Windows CI 另用普通具名实时会话验证 `Microsoft-Windows-Kernel-Process` 的进程启动事件。该会话关闭系统模式和经典 `EnableFlags`，按独立的自有父子进程与 QPC 窗口核对投递，只输出正控及丢失计数。这个实验的结论限于该 manifest provider 和版本。文件、磁盘、网络及 IPC 的普通会话覆盖分别需要自己的正控。 [System Providers 的会话要求](https://learn.microsoft.com/en-us/windows/win32/etw/system-providers)

`camera.survey_idle` 可选 `params.file_activity`。默认 `full` 请求文件操作起始和结束。`initiation` 在 ETW 会话层清除 `EVENT_TRACE_FLAG_FILE_IO`，保留 `EVENT_TRACE_FLAG_FILE_IO_INIT` 及同一套其余 flags。后者适合摸底文件操作的起始活动，结束状态与实际完成字节需要 `FileIo_OpEnd`。结果回显所选档位和系统报告的实际 flags。 [ETW 文件 flags](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_properties) · [FileIo_OpEnd](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-opend)

隔离 Windows 对照在同一负载下依次运行 `full` 2 MiB、`initiation` 2 MiB、`initiation` 4 MiB。比较核对过的自有文件创建、读、写，系统 OpEnd 计数、峰值、进程 CPU 时间和原生丢失。配置对照用于判断实际覆盖与减载，生产缓冲预设仍为 2 MiB。

## 目标实例短窗录制

在提升权限的独立进程中运行 `tracescalpel-capture.exe`。设置 `TRACESCALPEL_EVIDENCE_DIR` 指向已有私有目录。下面以 PowerShell 调用者自身为观测对象，录制 5 秒 UDP 元数据，最多保留 128 条。要测正控，在该窗口内让所选实例执行已知活动。

```powershell
$instance = Get-Process -Id $PID
$request = @{
  jsonrpc = '2.0'
  id = 'capture-1'
  method = 'camera.record_target'
  params = @{
    backend = 'sqlite'
    capture = @{
      seconds = 5
      processes = @(@{pid = $instance.Id; creation_filetime = $instance.StartTime.ToFileTimeUtc().ToString()})
      event_kinds = @('udp')
      max_rows = 128
    }
  }
}
$request | ConvertTo-Json -Depth 8 -Compress | .\tracescalpel-capture.exe
```

每次录制指定 1–60 秒、1–64 个不同进程实例、默认内存模式下 1–8,192 条保留上限，以及 `file_open`、`module_load`、`tcp`、`udp` 中至少一种。`module_load` 要求显式模块目录前缀。含 `file_open` 的请求另提供 1–8 个已授权的 NT 目录前缀 `file_path_prefixes`，每项最多 512 UTF-8 字节。匹配使用 ETW `OpenPath` 的原始拼写和路径组件边界。调用者可用 `GetFinalPathNameByHandleW(VOLUME_NAME_NT)` 获取参考拼写，覆盖还取决于 ETW 报告的实际路径。文件行归属使用开窗前已固定的发起线程。网络行按来源事件的主体 PID 归属。文件来源为经典 FileIo Create v3。网络来源为经典 TCP/IP 与 UDP/IP v2 中有主体 PID 和端点字段的 IPv4/IPv6 事件。 [文件打开事件](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-create) · [NT 路径查询](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfinalpathnamebyhandlew) · [TCP 事件](https://learn.microsoft.com/en-us/windows/win32/etw/tcpip) · [UDP 事件](https://learn.microsoft.com/en-us/windows/win32/etw/udpip)

采集实时过滤，默认在内存保留最多 2 MiB 详情，单条最多 4,095 字节。0.7.0 可选[分段缓冲](FILTERING.md)，将累计预算扩展到 24,576 行和 6 MiB，并在窗口内批量写临时文件。会话停止和排空后，录制将保留行、数据库索引和采集回执一起封存。清单中的 `source: "etw_target"` 和 `retained_metadata` 指向筛选后的 `source.jsonl`。索引结果的 `locator` 指向该文件的摘要和保留行序号。`etw_receipt.json` 记录 ETW 会话开关、丢失和清理状态，以及过滤、解码和预算计数。

用普通权限的 `tracescalpel.exe` 向同一个证据目录调用 `camera.verify_capture` 和 `camera.query_events`。查询按 `capture_id`、可选 PID 和 QPC [起点, 终点) 分页。查询未选中的 PID 时返回 `outside_scope`。观测范围和丢失情况由回执提供，其中 `unobserved_event_kinds` 列出没有任何保留行的请求事件类。断电前尚在内存中的短窗记录会丢失。保留时长、磁盘空间与更多事件类分别验证。
