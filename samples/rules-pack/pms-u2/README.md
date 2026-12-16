# 规则包：pms-u2（ZLG PMS-U2 / PWS1-135 储能 PCS）· v2

适用：ZLG 致远电子 PMS-U2 / PWS1-135 储能变流器系统，监控板 To_DSP ↔ DSP 的 CAN（DCAN-A，1 Mbps，29 位扩展帧）流量。
配套 DBC：`PMS-U2_can0_完整_v2.dbc`（v2.1，76 报文/1767 信号，GBK）。
协议事实与改进任务卡：`docs/改进实施计划-PMS-U2.md`。

> **v2（T1–T9 实施后）**：引擎已支持 `anchors`（T7 合成时间轴）/ `pairs`（T8 请求↔应答配对）/
> `heartbeat`（T8 生命帧看门狗）/ `pair_timeout`，并区分同 ID 多 DLC（T4）、解析 CM_ 中文注释（T5）。
> 本目录 `rules.yaml` 即 v2 可跑包；`rules-proposed.yaml` 保留为最初的目标形态参照（内容已并入 rules.yaml）。

## 文件

| 文件 | 说明 |
|---|---|
| `rules.yaml` | **v2 可跑**：anchors×1 / pairs×1 / rules×7（frame×2 / timeout×1 / signal×2 / heartbeat×1 / pair_timeout×1） |
| `meta.yaml` | vendor/model/version |
| `rules-proposed.yaml` | 扩展 schema 最初参照（已并入 rules.yaml，留档） |
| `fixtures/` | 回归夹具 + `expected.md`（实施后期望） |

## 规则（v2）

| 规则 | 级别 | 触发 | 说明 |
|---|---|---|---|
| LIFE_FRAME_PRESENT | info | frame `0x860ff11x` **dlc:8**，once | 生命/对时帧出现（T4 后只匹配 DLC8，DLC4 命令不再误命中） |
| PWR_SET_CMD | info | frame `0x865ff11x` **dlc:4**，once | 有功功率设置命令出现 |
| BUS_SILENCE | warn | timeout 200ms | 整条通道静默（健康日志最大帧间隔 10.5ms，不会误报） |
| P44_OUT_OF_RANGE | warn | signal P44，`$ < -14000 \|\| $ > 14000` | 有功设定越限（原始值范围 ±14000；u2 表 mult=1） |
| LIFE_WATCHDOG | fault | **heartbeat** `0x860ff11x` dlc:8，timeout 3s | 生命帧看门狗：总线有别的帧也能检出生命帧丢失（3s≈1.47×2.0387s） |
| SET_NO_ACK | warn | **pair_timeout** 参数设置→应答 | 设置命令无应答（配对 pass 产出，级别/文案在此声明） |
| ACK_RTT_HIGH | warn | signal RTT·参数设置→应答，`$ > 5` | 应答时延越限（实测中位 0.42ms / 最大 0.67ms） |

## 锚点与配对

- `anchors`：生命帧 `0x0860FF11` DLC8 载荷 `[0,0,年-100,月,日,时,分,秒]`，year_base=2000。
  无时间戳日志据此合成时间轴（先分段最小二乘拟合再按帧序号插值，ts_src 标 `syn`）。
- `pairs`：req `0x0865FF11/0x0860FF11` → resp `0x086511FD/0x086011FD/0x086A11FD`，DLC4，按 ParamId(data[0..1]) 配对算 RTT。

## 用法

```bat
batch_runner.exe --dir <日志目录> --dbc PMS-U2_can0_完整_v2.dbc --rules samples\rules-pack\pms-u2 --out <目录>\report.html --ext log
```
GUI：配置中心「规则引擎」卡挂载本目录 → 「↻ 重跑规则」热加载。

## 已知局限 / 注意

- **合成时间轴精度**：板载时钟 1s 分辨率，且与抓包主机时钟存在真实漂移；合成轴忠实跟随板载时钟，
  vs-主机基准实测 p95≈140ms（ems.log）。计划"拟合后 p95≈37ms"指量化平滑质量，非消除板载/主机漂移。
- **稀疏日志副作用**：仅含生命帧的稀疏日志（如夹具 no_ts.log）合成后帧间隔被拉到 ~1s，
  会触发 BUS_SILENCE / ACK_RTT_HIGH（属预期，真实密集日志无此问题）。
- **DBC 配套（数据侧）**：v2.1 尚缺 `0x0860FF11` DLC4（ParamCmd_Basic）与 `0x086011FD` DLC8（对时回显）两条定义；
  补齐前 DLC4 命令/DLC8 回显按"最接近定义"解码并加长度后缀分开（T4 已保证不串台），补齐后精确命中。
- 抓包设备时钟显示 2035 年 = **未对时**，不要把生命帧"年"当真实日期。

## 关键协议常数（供阈值设定）

- 生命帧 `0x0860FF11` DLC8 周期 **2038.1ms**（σ4.6），载荷 `[0,0,年-100,月,日,时,分,秒]`，UTC+8。看门狗阈值取 **3s**。
- 命令→应答时延实测中位 **0.42ms**、最大 0.67ms。
- 参数应答：Basic 组 `0x086011FD` ≈111ms、Common 组 `0x086511FD` ≈45ms（DSP 周期回读广播）。