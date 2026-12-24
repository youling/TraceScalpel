# Observation receipt · 观测回执

[English](#english) · [中文](#中文) · [Agent API](AGENT-API.en.md)

## English

Use the ordinary 0.8 reader to ask what one sealed source can support before opening event pages. The method reads only the local evidence root. It returns a `trace_scalpel.observation_receipt.v1` result of at most 64 KiB without event payloads. It verifies digests against the local manifest or content-addressed ID. Preserve the original manifest digest independently when handing off a capture. Integrity does not establish the identity of a producer or coverage of a real action.

Select exactly one ID. Supply both QPC bounds as canonical nonnegative decimal strings up to 9223372036854775807, or omit both. The lower bound is inclusive and the upper bound exclusive. Keep all wide integers as strings. A malformed ID or window returns `-32602`. A digest mismatch returns `-32010`.

| ID | Clock and default window | Expand via |
|---|---|---|
| `capture_id` | Entire sealed capture on its QPC domain | `camera.query_events` with capture ID, then locator SHA-256 and sequence |
| `timeline_id` | Parent capture QPC interval. Parent ETW first, runtime second | `camera.query_timeline` with timeline ID. For unplaced rows use `view=unplaced` without time bounds |
| `source_seal_id` | Entire stream on its own clock. Both default bounds are null | `camera.query_source` with source ID, then input hash and line |

### Example · 示例

Use the helper and three synthetic rows from [the guide](GUIDE.md) with a reader advertising `camera.observation_receipt`. Keep the same private evidence directory. Each call opens a fresh process.

使用[入门指南](GUIDE.zh-CN.md)的函数和三行合成事件。选择支持本方法的 0.8 普通读端，沿用同一个私有证据目录。以下每次调用都启动新进程。

```powershell
$params = @{ source_seal_id = $id; qpc_start = '10'; qpc_end = '30' }
$summary = Invoke-TraceScalpelExample 'camera.observation_receipt' $params
$summary.sources[0] | Select-Object source, coverage, rows, clock
$page = Invoke-TraceScalpelExample 'camera.query_source' $params
$page.events | Select-Object qpc, locator
```

Expect 3 total rows and 2 in the window, on input lines 3 and 4. Tick 30 is excluded. Both coverage and loss remain unknown. The source clock has no attestation.

预期全源 3 行、窗口内 2 行，定位到输入第 3、4 行。上界 30 不计入。覆盖和丢失均未知，来源时钟未经跨源确认。

### Interpretation

- Check `sources[].scope`, `filters`, `outside_scope` and `coverage` together. A disjoint capture window sets `outside_scope=true` and `coverage=unknown`. A window crossing a boundary is partial. Only the sealed selection can be complete. A stream with no known losses still has unknown completeness. A known gap or unplaced input makes the projection partial. Null means unavailable or inapplicable.
- `bounds.qpc_start/qpc_end` describe the full recording. Interactive observation can claim complete action coverage only inside `[ready_qpc,stop_qpc)`. Earlier retained rows remain queryable. Synchronous captures without readiness metadata use their original interval. Observed minima and maxima are inclusive stream extrema or placed native ticks when available. They do not establish continuous collection.
- `rows.total` covers the full source. `rows.in_window` counts across all pages. Runtime membership uses the placed sort point. A UTC bucket can overlap an edge without its sort point falling inside. Inspect `gaps` and the unplaced view before interpreting zero. `filtered` counts selection exclusions separately. Keep `loss.scope` and `loss.system_scope` with their counters. Budget and queue losses cover the capture. Native ETW losses cover the whole session. No per-window loss is inferred.
- `clock.state=native` can mean capture QPC or a caller-attested same-boot runtime binding. Check `basis`. An independent stream is `unattested`. For `estimated` UTC alignment, inspect the parent’s UTC sampling brackets, runtime calibration and each placed row’s `uncertainty_ms`. A tick period, a callback delay and an action-to-observation delay measure different things. Neither clock frequency nor a missing uncertainty proves zero error.
- Preserve the ID, exact window and `provenance` for a second reader. Hand over the full seal directories including the parent capture for timelines. The receipt can include process selectors and path prefixes. Keep it within the authorized evidence boundary. Missing or changed artifacts fail the read.

## 中文

在 0.8 普通读端调用 `camera.observation_receipt`，先看封存能支持什么判断，再按需查原始行。方法只读本地证据目录。结果采用 `trace_scalpel.observation_receipt.v1`，最多 64 KiB，不含事件正文。读端按本地清单或内容寻址 ID 校验摘要。交接采集时应独立保留原始清单摘要。完整性校验不能证明生产者身份或真实动作覆盖。

三个 ID 只选一个。`qpc_start`、`qpc_end` 同时省略或成对提供，使用不带前导零的非负十进制字符串，最大值为 9223372036854775807。范围左闭右开。宽整数保留字符串形式。ID 或范围格式错误返回 `-32602`，摘要校验不通过返回 `-32010`。见上方[示例](#example--示例)。

| ID | 默认范围 | 展开定位 |
|---|---|---|
| `capture_id` | 采集时钟的完整封存区间 | 用 `camera.query_events` 核对摘要和序号 |
| `timeline_id` | 父采集的 QPC 区间。先列父 ETW，再列运行时 | 用 `camera.query_timeline`。未放置行另传 `view=unplaced`，省略时间界限 |
| `source_seal_id` | 来源自身时钟的整个流。默认上下界均为 null | 用 `camera.query_source` 核对输入摘要和行号 |

- 合看 `scope`、`filters`、`outside_scope` 和 `coverage`。请求与采集区间完全不相交时，范围外为 true，覆盖为 unknown。跨边界时为 partial。complete 只适用于封存选择范围。独立流和导入来源即使没有已知丢失，也不能推断覆盖完整。已知缺口或未放置行会导致部分覆盖。null 表示未知或不适用。
- `bounds.qpc_start/qpc_end` 保留采集区间。交互观测只有在 `[ready_qpc,stop_qpc)` 内才可能完整覆盖动作。就绪前保留的行仍能查到。没有就绪记录的同步采集沿用原区间。观测极值表示流或已放置原生时间点的最小值和最大值，两端均含，不能证明连续覆盖。
- `rows.total` 是全源行数。`rows.in_window` 跨页计数，运行时只计已放置的排序点。UTC 时间桶可能与边界相交而排序点落在窗外。零行时先查 `gaps` 和未放置行。`filtered` 单列选择器排除。保留 `loss.scope` 和 `loss.system_scope`，行、字节、队列预算丢失属于整次采集，系统丢失属于整个 ETW 会话，不能分摊到查询窗口。
- `clock.state=native` 需结合 `basis` 区分采集时钟和调用者声明的同启动时钟。独立流为 unattested。UTC 估计为 estimated，检查父采集 UTC 采样区间、运行时校准报告和逐行 `uncertainty_ms`。时钟刻度、回调延迟和动作到观测的误差各自独立。频率或缺失的不确定度均不能证明零误差。
- 交接时保留 ID、查询区间和 `provenance`，提供完整封存目录。时间线还需要父采集目录。回执可能带进程选择器和路径前缀，仅在授权证据范围内保存。文件缺失或校验失败会中止读回。
