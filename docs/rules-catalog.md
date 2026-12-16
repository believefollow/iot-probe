# 规则包目录(rules-catalog,任务卡 B4)

> 登记在册的规则包:来源、适用对象、每条规则的含义与触发样例。
> 规则包是**数据不是代码**(ADR-6):YAML 放进任意目录,配置中心「规则引擎」卡挂载即生效,改完「↻ 重跑规则」秒级热加载。
> 生成新厂商规则包:把协议文档/阈值表粘给 AI + [点位表格式与AI转换指南.md](点位表格式与AI转换指南.md) 同样的提示词思路,产出本目录格式的 YAML 后人工校对一轮。

## 内置包(随软件分发)

| 包 | 位置 | 适用 | 事件码 |
|---|---|---|---|
| generic-bms | `samples/rules-pack/generic-bms/`(生成器:`gen_samples`) | 通用 BMS 温度/运行状态演示 | TEMP_OVER_LIMIT / TEMP_HIGH / MOTOR_IDLE |
| generic-heartbeat | `samples/rules-pack/generic-heartbeat/` | 通道静默(心跳丢失) | BUS_SILENCE |
| pms-u2 | `samples/rules-pack/pms-u2/` | ZLG PMS-U2/PWS1-135 储能 PCS CAN(配 v2.1 DBC)·v2 | LIFE_FRAME_PRESENT / PWR_SET_CMD / BUS_SILENCE / P44_OUT_OF_RANGE / LIFE_WATCHDOG / SET_NO_ACK / ACK_RTT_HIGH + anchors/pairs |
| demo-bms | `crates/websrv/assets/demo-bms.rules.yaml`(Web 演示数据) | Web 实时台演示:电机温度带持续时长+变化率 | MOTOR_TEMP_WARN / MOTOR_TEMP_FAULT / MOTOR_TEMP_DROP |

### generic-bms

| 规则 | 级别 | 触发条件 | 说明 |
|---|---|---|---|
| TEMP_OVER_LIMIT | fault | 信号 TempSensor > 32.0(瞬时) | 温度越限,消息含实测值 |
| TEMP_HIGH | warn | 30.0 < TempSensor ≤ 32.0 | 温度偏高预警 |
| MOTOR_IDLE | info | RunState == 2,`once: true` 只报一次 | 电机怠速状态提示 |

### generic-heartbeat

| 规则 | 级别 | 触发条件 | 说明 |
|---|---|---|---|
| BUS_SILENCE | warn | 通道 `candump` 静默 > 80ms | 心跳/周期帧丢失;消息含实际静默时长 |

### pms-u2

ZLG PMS-U2 / PWS1-135 储能变流器,监控板 To_DSP ↔ DSP 的 CAN(DCAN-A 1Mbps 29 位扩展帧)。配套 DBC `PMS-U2_can0_完整_v2.dbc`(v2.1)。协议事实与改进任务卡见 [改进实施计划-PMS-U2.md](改进实施计划-PMS-U2.md);夹具与期望见 `samples/rules-pack/pms-u2/fixtures/expected.md`。

**v2(T1–T9 实施后)**:引擎已支持 DLC 区分(T4)、CM_ 中文注释(T5)、anchors 合成时间轴(T7)、pairs 配对(T8)、heartbeat 看门狗(T8)。

| 规则 | 级别 | 触发条件 | 说明 |
|---|---|---|---|
| LIFE_FRAME_PRESENT | info | frame `0x860ff11x` **dlc:8**,once | 生命/对时帧出现(周期标称 2038ms);T4 后只匹配 DLC8 |
| PWR_SET_CMD | info | frame `0x865ff11x` **dlc:4**,once | 有功功率设置命令(抓包中全部 ParamId 44) |
| BUS_SILENCE | warn | 通道静默 > 200ms | 健康日志最大帧间隔 10.5ms,不误报 |
| P44_OUT_OF_RANGE | warn | P44 原始值 < -14000 或 > 14000 | 有功设定越限(u2 表 mult=1,按原始值) |
| LIFE_WATCHDOG | fault | **heartbeat** `0x860ff11x` dlc:8,> 3s | 生命帧看门狗:总线有别的帧也能检出生命帧丢失(3s≈1.47×2.0387s) |
| SET_NO_ACK | warn | **pair_timeout** 参数设置→应答 | 设置命令无应答(配对 pass 产出) |
| ACK_RTT_HIGH | warn | RTT·参数设置→应答 > 5ms | 应答时延越限(实测中位 0.42ms) |

另有 `anchors`(生命帧时钟合成无时间戳日志的时间轴,标 syn)与 `pairs`(按 ParamId 配对算 RTT)。

> 实测(v2 包 + v2.1 DBC):fd_err/life_cmd_ack PASS;gap **FAIL**(看门狗 fault);no_ts **WARN**(稀疏夹具合成后帧间隔≈1s 触发 BUS_SILENCE/ACK_RTT,属预期)。合成轴 vs 主机基准 p95≈140ms(板载时钟漂移,详见包 README)。`rules-proposed.yaml` 为最初目标形态留档(已并入 rules.yaml)。

### demo-bms(持续时长 + 变化率示范)

| 规则 | 级别 | 触发条件 | 说明 |
|---|---|---|---|
| MOTOR_TEMP_WARN | warn | Temp > 50 持续 1s(`for`) | 不到 1s 的尖峰不报,压掉抖动误报 |
| MOTOR_TEMP_FAULT | fault | Temp > 60 持续 1s | 越限告警 |
| MOTOR_TEMP_DROP | warn | Temp 变化率超阈(`on_rate` 滑动窗口) | 温度骤降/骤升爬坡异常 |

## 规则语法速查(详见 ADR-9 与 rules.rs)

```yaml
pack: <厂商-机型>            # 包名,事件 rule_ref.pack 引用它
meta: { vendor: x, model: y, version: "1.0" }
rules:
  - id: <事件码>             # 进事件 evidence.rule_ref.rule_id
    level: info|warn|fault
    on: signal               # 四类触发:signal / timeout / frame / rate
    signal: <信号名>          # 解码出的信号键(DBC 裸名/寄存器工程名)
    when: "$ > 32.0"         # 表达式:$=当前值 prev=上一拍;支持位运算/hex
    for: 1s                  # 可选:持续时长(压抖动)
    once: true               # 可选:只报一次
    message: "…{value}…"      # 模板:{value} {timeout} {silence} 等
  - id: BUS_SILENCE
    on: timeout
    channel: "candump"       # 通道别名匹配
    timeout: 80ms
```

## 行业包(可选付费内容:有付费信号才开工)

> 以下为预留登记位——用户/AI 按协议文档生成后放 `rules-pack/<厂商>/<机型>/` 即生效;
> 软件不内置不爬取厂商阈值。

| 包(预留) | 适用 | 状态 |
|---|---|---|
| pcs-<品牌> | 储能 PCS 阈值(电网电压/母线功率/绝缘) | 待真实样本 |
| bms-<品牌> | 电池簇(温度梯度/压差/SOC 突跳) | 待真实样本 |
| canopen-robot | 机器人 CANopen(EMCY 错误码/NMT 状态跳变) | 待真实样本 |
| gb27930-charge | 充电流程(BHM/BRM 超时、BCP 异常) | 待真实样本 |

## AI 生成规则包的最小提示词

```
你是协议/现场工程师。把下面的协议文档段落转成 IoTProbe 规则包 YAML:
- 只输出 YAML,pack=<厂商>-<机型>;规则 id 用大写蛇形
- 每条规则:level/on/trigger/message 四要素;瞬时阈值不写 for,防抖动写 for
- 值域/阈值必须来自文档原文,不得编造;文档没给的不要造规则
- message 模板使用 {value} 等占位符,中文可读
协议文档:<粘贴>
```
