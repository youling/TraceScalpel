# Pause and resume a Windows observation / 暂停与恢复 Windows 观测

## 中文

用同一条标准输入输出连接控制一次观测。采集仍需已获授权的提升权限进程。读者可用普通权限的 `tracescalpel.exe` 和同一个 `TRACESCALPEL_EVIDENCE_DIR` 读回已封存的快照。一次短采集沿用[原有流程](ACTION-HANDOFF.en.md)，未请求暂停时直接保存 `capture_id`。

1. 调用 `camera.start_capture` 并保存 `observation_id`。轮询 `camera.capture_status`，等到 `recording` 且有 `ready_qpc` 再执行动作。
2. 调用 `camera.pause_capture`。首次成功请求锁定排他截止点 `stop_qpc`，状态从 `pausing` 经 `sealing` 进入 `paused`。系统会停止 ETW、排空队列并独立封存该段。暂停期间无后台采集线程，连接仍由这次观测占用。
3. 保存 `paused` 返回的 `session_id` 和 `segments[].capture_id`。调用 `camera.resume_capture` 后从 `starting` 重新等待 `recording`。恢复只接受原观测 ID，按原 PID、进程创建 FILETIME 和采集配置重新核验。进程已退出或身份变更会导致失败。
4. 调用 `camera.stop_capture`，等到 `sealed` 或 `failed`。录制中停止会经历 `draining` 和 `sealing`。暂停中停止会直接结束，不再启动采集。暂停排空途中收到停止请求也不会重新开始。正常断开连接会尝试停止、收尾并等待工作线程退出，断开后无法继续控制。请在关闭前保存最终快照 ID。

每段沿用原定时长（1 至 60 秒），到期自动结束观测。最多 8 段，第 8 段暂停后仍能停止。整次观测最多 64 个标记，只有录制中才能新增。原 ID 和相同标签重试会返回原时刻及所属段。标记范围查询限同一段，跨段请用 QPC。每段的行数、缓存和丢失单独核算。

`session_id` 始终指向最近一次**成功发布**的不可变快照。恢复后，下一次封存前它仍指向此前的快照。失败时请检查 `failure` 和全部 `segments`。发布失败也保留已成功封存的各段 ID。顶层 `capture_id` 和 `coverage_complete` 仅针对当前段。

`camera.query_session` 逐段核验并只合并各段的 `[ready_qpc, stop_qpc)`。上一段停止至下一段就绪为缺口，跨缺口查询的覆盖为 `partial`。暂停、失败、断开的快照以 `end_qpc: null` 表示未知的后续区间。缺口无记录不能证明没有活动。时间戳为同次观测的十进制 QPC 字符串。原始单段查询仍可查看就绪之前已保留的行。

## JSON-RPC examples / 调用示例

Replace the IDs with returned values. Wait for each state as described above or below. / 请替换为实际 ID，按状态逐步调用。

```jsonl
{"jsonrpc":"2.0","id":1,"method":"camera.pause_capture","params":{"observation_id":"observation-..."}}
{"jsonrpc":"2.0","id":2,"method":"camera.capture_status","params":{"observation_id":"observation-..."}}
{"jsonrpc":"2.0","id":3,"method":"camera.resume_capture","params":{"observation_id":"observation-..."}}
{"jsonrpc":"2.0","id":4,"method":"camera.capture_status","params":{"observation_id":"observation-..."}}
{"jsonrpc":"2.0","id":5,"method":"camera.stop_capture","params":{"observation_id":"observation-..."}}
{"jsonrpc":"2.0","id":6,"method":"camera.query_session","params":{"session_id":"session-...","limit":16}}
```

`qpc_start` / `qpc_end` are optional decimal strings. Use `limit` 1–128 and pass `next_cursor` back as `cursor` with the same ID and bounds until null. / 可选起止参数用十进制字符串，保持 ID 和时间范围不变，逐页传回游标，直至为空。

## English

Control the observation on the original stdio connection. Live recording still needs an authorized elevated capture process. An ordinary `tracescalpel.exe` reader needs access to the same evidence directory. The [single-window workflow](ACTION-HANDOFF.en.md) still returns a standalone `capture_id` without creating a session snapshot.

1. Keep the `observation_id` from `camera.start_capture`. Poll `camera.capture_status` until `recording` with a fresh `ready_qpc` before each action.
2. Call `camera.pause_capture`. The first accepted cutoff is exclusive. Wait through `pausing` and `sealing` until `paused`. The worker stops ETW, drains and seals this segment, then exits. The paused observation retains the connection.
3. Save the snapshot `session_id` and all `segments[].capture_id` values. Call `camera.resume_capture` with just the observation ID. Wait through `starting` for a new ready tick. Each restart rechecks the original PID and creation FILETIME with unchanged selectors. A departed or replaced process fails the restart.
4. Call `camera.stop_capture` and wait for `sealed` or `failed`. Recording stops via `draining` and `sealing`. Stopping during a pause or its drain ends the observation without restarting. Normal EOF requests cleanup and joins any worker. Save the final ID before disconnecting.

Each segment uses the original 1–60 second deadline and its own row, buffer and loss accounting. Expiry ends the observation. After eight segments a paused observation can still be stopped. The observation allows 64 markers total. Add new markers only while recording. Retrying an ID with the same label returns the original tick and segment. Marker ranges stay within one capture. Use QPC across captures.

The latest successful `session_id` remains stable through a restart until a new snapshot is published. Inspect `failure` and `segments` after errors. Sealed capture IDs survive publication failures. Top-level `capture_id` and `coverage_complete` refer to the current segment only.

`camera.query_session` verifies the linked evidence and merges only `[ready_qpc, stop_qpc)` from each segment. A query spanning the gap from stop to the next ready tick reports partial coverage. Paused, failed and closed snapshots report an open tail with `end_qpc: null`. An empty gap cannot establish inactivity. Use individual captures for retained pre-ready events.

## Owned Windows control / Windows 自有进程验证

The first command is for authorized elevated Windows CI. The second reads the exported bundle without starting ETW. Check `reader_elevated` for the actual token. / 首条命令仅供已授权的提升权限 Windows CI 使用，目标为脚本自建的本机回环测试进程。第二条仅独立读回，请核对输出中的实际权限。

```powershell
python -B validation/session_control.py target/debug --export ./fresh-session
python -B validation/session_control.py target/debug --verify ./fresh-session
```
