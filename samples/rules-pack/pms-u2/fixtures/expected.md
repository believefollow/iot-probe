# 回归夹具期望（pms-u2 · T1–T9 实施后）

运行：
```bat
batch_runner.exe --dir samples\rules-pack\pms-u2\fixtures --dbc <PMS-U2_can0_完整_v2.dbc> --rules samples\rules-pack\pms-u2 --out <目录>\report.html --ext log
```
> `--dir` 递归扫描；`--out` 可给目录（自动落 batch_report.html）。

**实施后实测（v2 包 + v2.1 DBC）**：fd_err PASS、life_cmd_ack PASS、gap **FAIL**（看门狗 fault）、no_ts **WARN**（合成轴稀疏副作用，见下）。

## life_cmd_ack.log（同 ID 多 DLC + 命令/应答配对）

帧：`0x0860FF11` DLC8 生命帧 + DLC4 命令；`0x086011FD` DLC8 回显 + DLC4 应答；`0x0865FF11` DLC4 命令 → `0x086511FD` DLC4 应答（ParamId 44=100）；`0x0860FF11` DLC4 命令（ParamId 6）→ `0x086011FD` DLC4 应答。

| 项 | 实施后期望 |
|---|---|
| LIFE_FRAME_PRESENT | 1 条 info（once，**只匹配 DLC8**） |
| PWR_SET_CMD | 1 条 info（DLC4） |
| BUS_SILENCE / P44_OUT_OF_RANGE | 0 |
| DLC 串台（T4） | 已修复：`0x86011FDx·ParamId`=6（DLC4 应答）与 `0x86011FDx/8·ParamId`=0（DLC8 回显）**分离**；生命帧 DLC8 与命令 DLC4 各自独立序列 |
| 配对（T8） | **2 次**配对（ParamId 44 与 6），RTT≈0.42ms；RTT·参数设置→应答 信号 2 点 |

## no_ts.log（无时间戳，10 个生命帧锚点）

| 项 | 实施后期望 |
|---|---|
| 时间轴（T7） | 合成（10 锚点≥8），跨度≈21s，时基标 **syn**，告警"日志无时间戳:时间轴为合成" |
| 曲线 | 按帧序号插值展开（不再塌成竖线） |
| LIFE_FRAME_PRESENT | 1 条 info |
| ⚠ 稀疏副作用 | 本夹具仅 22 帧（无填充帧），合成后帧间隔≈1s → BUS_SILENCE（200ms）与 ACK_RTT_HIGH（>5ms）触发，判 WARN。**属预期**：真实密集日志（can0_1.log 376k 帧）帧间隔 ms 级，无此问题 |

> 锚点 <8 个时 T7 拒绝合成并提示"全部 t_ns=0…挂载含 anchors 的规则包可合成"。

## fd_err.log（CAN FD + 错误帧）

帧：`086511FD##12C006400`（FD，flags=1，data=2C006400）；`20000080 [8] …`（错误帧）；`20000004#X`（错误帧）。

| 项 | 实施后期望（T9） |
|---|---|
| FD 行 | 4 字节、ParamId=44、P44=100（flags=1 不混入数据） |
| 错误帧 | 不入帧表/ID 统计，计入 channel.error_frames=2，各产 1 条 Info 事件 |
| 帧数 | 1（仅 FD 数据帧） |

## gap.log（生命帧间隔 6s，期间 100ms 填充帧）

| 项 | 实施后期望（T8） |
|---|---|
| BUS_SILENCE | 0（填充帧间隔 100ms < 200ms，通道不静默） |
| LIFE_FRAME_PRESENT | 1 条 info |
| LIFE_WATCHDOG | **1 条 fault**（生命帧静默 6s > 3s，t=3.000s 触发）→ 文件判 FAIL |

> 本夹具证明"通道静默 timeout ≠ 某 ID 心跳丢失"：总线一直有帧，但生命帧断了 6s，heartbeat 看门狗直接成 fault。