# 模块事件锚点与独立回读

模块锚点在封存中由 `capture_id`、事件序号、来源摘要和原始 QPC 确定。先从采集到的一条事件出发，按显式 QPC 区间查询两边，再缩小半径。时间邻近、同进程实例和重复出现分别保留为观测条件。业务或因果解释需要独立证据。

## 采集与时间口径

在 `camera.start_capture` 或 `camera.record_target` 的 `capture` 中加入 `"event_kinds":["module_load"]` 和 `module_path_prefixes`。选择经典 ETW Image Load v2/v3 的加载事件。Windows 实测的 v3 TDH 模式仍提供 `ProcessId` 和 `FileName`，按字段名读取。归属用事件主体 PID 及已核验的创建时间，检查原始模块路径与目录边界，记录选中的模块路径和事件编号。已加载图像的 rundown 与卸载单独识别。封存中记录的是选中的原生事件元数据，定位指向带摘要的 `source.jsonl`。 [Windows Image Load](https://learn.microsoft.com/en-us/windows/win32/etw/image-load)

自有控制先从时钟频率换算一格 QPC 的宽度，再测 QPC 连续读取的最小正步长。动作真值以自有装载调用前后和模块内已知处理点的 QPC 为界。启用 `measure_visibility` 时，在回调完成来源和范围匹配后、序列化前取一次 QPC。原始 ETW 记时到该点的差包括 Windows 缓冲和本地解码。跨线程同格或相邻一格的顺序保持歧义。 [Windows QPC](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps)

## 独立读取与预算

读者先调用 `camera.verify_capture`，再用 `camera.query_events` 读取实际锚点和前后半开窗口。首屏脚本限制每个子窗的页数，提供快照和查询指纹、计数、来源状态、裁剪及代表证据定位。按需展开沿用原查询条件与游标。未选的事件类型、已观测来源在短窗内零匹配，以及外部来源未对齐分别呈现。未校准外部来源仅附带独立引用。

试用 ZIP 附带该摘要脚本。摘要可在 Python 3.9 或更高版本运行。第三个位置参数是已封存的捕获 ID。已知定位时加上 `--sequence` 与 `--qpc`，直接定位到已观测锚点。

```powershell
python -B validation/anchor_report.py .\tracescalpel.exe .\evidence etw-1234-5678 --require-ordinary
```

首屏脚本从一个候选模块锚点逐步查询 ±32、±12 和 ±2 毫秒。返回相对范围、同实例计数和并发实例计数，原始时刻由查询参数和证据定位提供。同一封存和查询由独立读者复现。摘要组成了现有接口的多个有界调用，本阶段以回执中的实际调用次数和响应字节评估组合成本。

## 自有控制

安静场景与并行场景分别加载 30 个唯一命名的自有 DLL 副本。盲读先根据封存的实际模块行、文件行和回环 UDP 构建候选关系。随后才读取独立动作真值并核对 QPC、文件路径和端口，另外保留未选 TCP、缺失来源及一个无校准时钟域的对照。人工动作标记继续走独立的既存 TCP 正控。
