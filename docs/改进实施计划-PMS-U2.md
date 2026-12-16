# 改进实施计划 — PMS-U2 场景（供执行 AI 逐卡实施）

> 本文件是**可执行任务卡**，不是综述。每张卡给出：问题、已核实的 `文件:行号`、改法（代码 sketch）、验收命令与期望、依赖。
> 行号核实日期：2026-12-12（执行前请重新 grep 确认，代码可能已变动）。
> 背景来自对引擎的系统审查;本计划只保留**本项目（ZLG PMS-U2 / PWS1-135）落地所需**的改动。
> 场景数据：`D:\dev\rea\u2_pcs\can0_1.log`（376,615 帧、72 ID、**无时间戳**）、`D:\dev\rea\ems.log`（99,146 帧、带相对时间戳、342.77 s）、DBC `D:\dev\tools\protocols\PMS-U2_can0_完整_v2.dbc`（v2.1，76 报文/1767 信号，GBK）。
> 规则包与回归夹具已随本计划写入 `samples/rules-pack/pms-u2/`（见该目录 README）。

## 0. 协议事实（改代码前必读，全部已反编译/实测确认）

- 扩展帧 ID = `0x0800_0000 | (grp<<16) | low16`；grp `0x060`(ParamId 1–19)/`0x065`(20–400)/`0x06A`(>400)。
- **同一 ID 两种 DLC**：
  - `0x0860FF11`：**DLC8 = 生命/对时帧**（监控板→DSP，`[0,0,年-100,月,日,时,分,秒]`，周期 **2038 ms**）；**DLC4 = Basic 组参数命令**。
  - `0x086011FD`：**DLC4 = 参数应答**；**DLC8 = 生命帧同载荷回显**（641 帧中 595 帧紧随生命帧）。
- `0x0865FF11` DLC4 = Common 组参数设置命令（抓包中全部 ParamId 44 有功设定）；`0x086511FD`/`0x086A11FD` DLC4 = 应答。
- 命令→应答时延实测中位 **0.42 ms**、最大 0.67 ms；应答值与命令值全等。
- 生命帧时钟只有 **1 s 分辨率**、周期 2.0387 s → 相邻读数差在 2 s/3 s 间跳动，**朴素逐段插值误差 p95≈646 ms，必须先最小二乘拟合**（拟合后 p95≈37 ms）。
- DBC v2.1 已含 `BA_ "GenMsgCycleTime"`（67 条实测周期）与中文 `CM_` 注释（1481 信号 + 7 报文）。
- ⚠️ Index 44/45 在 u2 的 sinexcel.csv 里 mult=1（pcs 表是 10），DBC 按 u2 表生成 → P44 因子 (1,0)、范围 ±14000（原始值）。规则阈值按**原始值**写。

## 1. 当前行为基线（实测，改动后不得回退）

```bat
batch_runner.exe --dir <日志目录> --dbc <v2.1.dbc> --rules samples\rules-pack\pms-u2 --out <目录>\report.html --ext log
```
- `--out` 必须是 **HTML 文件全路径**（给目录会 panic `os error 5`）；`--ext` 不带点；`--rules` 是**目录**（`load_pack_dir`）。
- 退出码：0 全 PASS；1 有 FAIL/无文件；2 用法错误；101 panic。
- 批处理报告**与 DBC 无关**（只有汇总表，无解码信号/覆盖率）——T3 要修。
- 无时间戳日志：所有 `t_ns=0`，曲线塌成竖线，`for`/timeout/rate 全失效，**无任何提示**——T7 要修。
- 同 ID 不同 DLC 串台：DLC4 命令被按 DLC8 解码、DLC8 回显被按 ParamAck 解码——T4 要修。
- `for: 2s` 实际 ≈2 µs（ns 与 ms 直接比较）——T1 要修。

---

## T1【P0】规则 `for` 持续时长单位错误（一行修复 + 回归测试）

- **问题**：`held`（ns）与 `rule.for_ms`（ms）直接比较，`for: 2s` ≈ 2 µs，10 ms 毛刺即误报 fault。
- **位置**：`crates/core/src/rules.rs:620`
  ```rust
  if !state.emitted && held >= rule.for_ms {
  ```
- **改法**：
  ```rust
  if !state.emitted && held >= rule.for_ms.saturating_mul(1_000_000) {
  ```
- **验收**：
  1. 新增单元测试：信号只高 10 ms（两个采样点）+ `for: 2s` → **0 事件**；持续 2.5 s → 1 事件。
  2. `cargo test -p iotprobe-core rules` 全绿。
- **依赖**：无。**先做这张**（消除误报，后续夹具判定才可信）。

## T2【P0】DBC 冲突透明化 + 自动匹配去重叠

- **问题**：新旧 DBC 4 条报文 ID 全重叠。`[新,旧]` 顺序旧 DBC 整份被跳过、零贡献；顺序一反 **82 个参数量纲错 1000 倍**。界面只报"4 条未覆盖"，不说是哪些 ID/谁生效。自动匹配"命中≥2 个 ID 全部启用"会把重叠 DBC 一起勾上。
- **位置**：
  - `crates/app/src/load.rs:102-105`（merge + 告警文案）
  - `crates/core/src/dbc.rs:57-70`（`merge` 返回 skipped）
  - `crates/app/src/main.rs:3078-3086`（`dbc_match_pick`：`*ids >= 2` 全启用）、调用点 `main.rs:867`
  - `crates/core/src/bin/batch_runner.rs:93-99`（merge 丢弃 skipped）
- **改法**：
  ```rust
  // load.rs: 告警列出 ID + 胜出方 + 丢弃信号数;整份无效单独提示
  let skipped = merged.merge(dbc::parse(&text));
  if !skipped.is_empty() {
      let lost: Vec<String> = skipped.iter().map(|k| format!(
          "0x{:X}{}(生效自 {},丢弃 {} 信号)",
          k & 0x1FFF_FFFF, if k>>31!=0 {"x"} else {""},
          merged.owner_of(*k), dropped_sigs(*k))).collect();
      warnings.push(format!("DBC {}:与先前启用冲突 {} 条 → {}", p.display(), skipped.len(), lost.join("、")));
      if skipped.len() == this_count {
          warnings.push("该 DBC 报文已全部被覆盖,建议取消勾选".into());
      }
  }
  // main.rs dbc_match_pick: 按得分降序贪心,候选命中 ID 已被前面选中 DBC 全覆盖则不启用
  ```
  （`Dbc` 需补 `owner_of(key)`/`dropped_sigs(key)` 辅助；batch_runner 同样把 skipped 打进 stderr。）
- **验收**：同时启用 v2.1 + 旧 `参数与命令帧.dbc` → 告警明确列出 4 个冲突 ID 与"旧 DBC 整份无效"；自动匹配不再同时勾选两者。
- **依赖**：无。

## T3【P0】batch_runner 入口健壮性 + 报告复用

- **问题**：`--help` 报未知参数；`--out` 给目录/缺值/DBC 不存在/规则包非法 → panic(101)；报告不含 DBC 覆盖与信号统计。
- **位置**：`crates/core/src/bin/batch_runner.rs:42-47`（取值不查边界）、`:71`（未知参数）、`:78`（用法）、`:87/103/110`（`expect`）、`:109-110`（`load_pack_dir().expect`）；可复用 `crates/core/src/export.rs:503-604`（`checkup_html_frag` 已能生成含 DBC 覆盖/通道/事件/信号统计的报告）。
- **改法**：
  ```rust
  fn value_at(args:&[String], i:&mut usize, flag:&str) -> Result<String,String> {
      *i += 1; args.get(*i).cloned().ok_or_else(|| format!("{flag} 缺少参数值"))
  }
  "--help"|"-h" => { println!("{USAGE}"); std::process::exit(0); }
  // main → fn run() -> Result<(),String>; Err → eprintln!("错误: {e}") + exit(2)
  // --out 为目录或无扩展名 → <目录>/batch_report.html,自动建父目录
  // --ext 去前导点;每文件复用 checkup_html_frag 生成可折叠 <details>(DBC 覆盖 hit/total、Top30 信号、事件)
  ```
- **验收**：`--help` 退出 0；`--out` 给目录不再 panic；非法 DBC/规则包 → 退出 2 + 中文错误；报告含 "DBC 覆盖 376615/376615" 与 ParamId/P44 是否出现。
- **依赖**：无（与 T1/T2 并行）。

## T4【P0】DBC 报文按 DLC 维度区分（同 ID 多 DLC）

- **问题**：解码只按 ID 取报文，DLC 只存不用；同 ID 重复定义静默覆盖。导致 `0x0860FF11` DLC4 命令被按 DLC8 解码、`0x086011FD` DLC8 回显被按 ParamAck 解码（给 ParamId 序列塞 641 个 0）。
- **位置**：
  - `crates/core/src/dbc.rs:97-98`（DLC 只存不用）、`:288/300`（只按实际长度越界检查）
  - `crates/core/src/dissect/mod.rs:930` 与 **`:1608`**（两处 `decode_message(dbc, key, d)` 都要改）
  - `crates/app/src/main.rs:4208-4209/4228/8853-8863`（DLC 仅显示；同 ID 跳转/聚合只按 ID）
- **改法**：
  ```rust
  // dbc.rs: 报文表加 DLC 维度
  pub struct Dbc { pub msgs: HashMap<u32,MsgDef>, by_id: HashMap<u32, Vec<(u8/*dlc*/, u32/*key*/)>>, .. }
  impl Dbc {
      /// 精确 DLC 优先 → dlc<=len 的最大者 → 任意;返回是否精确
      pub fn msg_for_len(&self, id_key:u32, len:usize) -> Option<(&MsgDef,bool)> { .. }
  }
  // dissect/mod.rs 两处: let (m, exact) = dbc.msg_for_len(key, d.len());
  //   不精确 → 摘要加 "DLC≠DBC(8/4)" 前缀,信号键加长度后缀 "CAN 0x860FF11x/4·…",不并入另一 DLC 序列
  // 帧过滤支持 dlc:4;详情"同 ID 跳转"与聚合键加入 len
  ```
- **DBC 配套**（数据，不改代码）：v2.1 之后补 `0x0860FF11` DLC4（ParamCmd_Basic）与 `0x086011FD` DLC8（对时回显）两条定义；本计划夹具已按"工具支持后"的期望写好。
- **验收**：夹具 `fixtures/life_cmd_ack.log` 中 DLC4 命令与 DLC8 生命帧解出**不同**信号序列；ParamId 序列不再混入回显的 0。
- **依赖**：建议在 T5（CM_）之后或同批，因都动 `dbc.rs` 数据结构。

## T5【P1】解析 `CM_` 注释（中文名/单位/倍率）

- **问题**：`CM_` 被丢弃，信号树/图例/详情只用英文 `sig.name`。v2.1 有 1481 条信号注释 + 7 条报文注释（含中文、倍数、监控地址）。
- **位置**：`crates/core/src/dbc.rs:179`（`// CM_/BA_/BS_/NS_ 等忽略`）；展示 `crates/app/src/main.rs:3986-3988/8706-8718/4259-4262`。
- **改法**：
  ```rust
  } else if line.starts_with("CM_ ") {
      let toks: Vec<&str> = line.split_whitespace().collect();
      let text = match (line.find('"'), line.rfind('"')) {
          (Some(a),Some(b)) if b>a => line[a+1..b].to_string(), _ => continue };
      match toks.get(1) {
          Some(&"BO_") => if let Some(k)=find_msg(&dbc,toks[2]) { dbc.msgs.get_mut(&k).unwrap().comment=text; },
          Some(&"SG_") => if let Some(k)=find_msg(&dbc,toks[2]) {
              for s in &mut dbc.msgs.get_mut(&k).unwrap().sigs { if s.name==toks[3] { s.comment=text.clone(); } } },
          _ => {}
      }
  }
  // find_msg: 先按十进制 ID(v2.1 写法),再按报文名(旧 DBC 写法)
  ```
  展示：信号树行 `P44_Active_power_setpoint  有功功率设置 / Active power setpoint`，悬停全文；详情加"说明"列。
- **验收**：加载 v2.1 后信号树/详情显示中文名；`CM_ BO_ 2287997437` 的报文注释可见。
- **依赖**：与 T4 同批（都改 `dbc.rs`）。

## T6【P1】多路复用按选择器值分组折叠

- **问题**：mux 报文下平铺（本日志 `0x86511FDx` 组 72 项）；缺"按 ParamId 值二级折叠"、选择器→信号跳转；ParamId 本身不该当曲线。
- **位置**：`crates/core/src/dissect/mod.rs:935` 附近（记录信号所属选择器/取值）；`crates/app/src/main.rs:8553-8566/8697-8752`（信号树）。
- **改法**：解码时 `sigs.mux_of.insert(sk, (sel_name, mx))`；`Series` 加 `mux_of: Option<(String,u64)>`；信号树按 `(选择器,取值)` 归子组，组头 `ParamId = 44 (1)` 可折叠；点击 ParamId 曲线点弹出该值信号列表；选择器信号默认不进绘图。
- **验收**：381 信号的 mux 报文按实际出现的 71 个值分组折叠，不再是一个长列表。
- **依赖**：T4/T5。

## T7【P0】无时间戳日志合成时间轴（锚点拟合 + 标注"合成"）

- **问题**：candump 无时间戳 → 全部 `t_ns=0`，时间轴/曲线/规则静默失效，无提示。
- **位置**：
  - `crates/core/src/ingest/candump.rs:137`（`None => 0`）
  - `crates/core/src/model.rs:8`（`TsSrc` 现有 Sw/Hw/Mcu/Wall，**无 Synth**）
  - `crates/core/src/dissect/mod.rs:351-354`（时间基准归零）、`:1262`（`ts_src` 赋值）、`:1342-1347`
  - `crates/app/src/plot.rs:79-83`、`main.rs:3783`
  - 对照已有提示实现：`ingest/hexlog.rs:175-177`
- **改法**：
  ```rust
  // model.rs: TsSrc 增加 Synth(label "syn", rank 最低)
  // 新文件 core/src/timeline.rs:
  pub struct AnchorSpec { id:u32, ext:bool, dlc:u8, year_base:i64, clock:[usize;6] } // 来自规则包,核心不内置厂商
  pub fn synthesize(recs:&mut [Record], a:&AnchorSpec) -> Result<Stats,String> {
      let anc: Vec<(usize,f64)> = recs.iter().enumerate()
          .filter_map(|(i,r)| a.clock_secs(r).map(|s|(i,s))).collect();
      if anc.len() < 8 { return Err("锚点帧不足 8 个,不合成".into()); }
      let fitted = piecewise_lsq(&anc);   // 时钟1s量化:对"读数~锚点序号"分段最小二乘(跳变>5s分段)
      for w in fitted.windows(2) {        // 锚点间按帧序号线性插值
          let ((i0,t0),(i1,t1)) = (w[0],w[1]);
          for i in i0..=i1 {
              recs[i].t_ns = ((t0 + (i-i0) as f64/(i1-i0) as f64*(t1-t0))*1e9) as u64;
              recs[i].ts_src = TsSrc::Synth;
          }
      }
      extrapolate_both_ends(recs,&fitted)
  }
  // 调用点: dissect/mod.rs:350 "时间基准归零"之前;
  // candump.rs::parse 末尾 saw_ts==false → warns.push("日志无时间戳:时间轴为合成(锚点=…,p95≈40ms)")
  ```
- **验收**：`can0_1.log` 得到 ≈1304 s 时间轴（641 锚点，间隔中位 587 帧），界面标"合成"；用 ems.log 真实时间戳做基准，合成误差 p95≤40 ms；毫秒级时延显示"间隔 N 帧"而非 ms。
- **依赖**：T8 的锚点定义（规则包 `anchors`）；可先用内置 PMS-U2 锚点常量跑通，再迁移到规则包。

## T8【P1】PMS-U2 规则包扩展：生命帧看门狗 + 请求↔应答配对

- **问题**：现有 `timeout` 是"整条通道静默"，心跳 ID 断了但总线有别的报文时 **0 事件**；无配对能力；`frame_id` 只匹配摘要首 token 前缀（看不到 ParamId/值/DLC）；每规则最多 100 事件且静默截断。
- **位置**：`crates/core/src/rules.rs:46-52`（OnKind）、`:736-782`（timeout）、`:790-823`（frame）、`:522`（MAX_EVENTS_PER_RULE）；加法位置 `dissect/mod.rs` 的 `Mode::Can(_)` 分支 `:917-944`（仿 Modbus 配对 `:697-698/755-775`、`canopen.rs:233-303` SdoPairer、通道收尾超时 `:1174-1214`）。
- **改法**：
  ```rust
  // rules.rs: OnKind 增加 Heartbeat / PairTimeout;RuleYaml 增加 anchors/pairs/dlc/period 字段
  // Heartbeat: 与 run_timeout_rule 同骨架,分组键 (source,channel,摘要首token[,len]);frame_id 相等比较而非前缀
  // dissect CAN 分支、DBC 解码之前:
  can_pairers.entry((src,ch)).or_default().feed(&mut dec, fi, rec.t_ns, id, ext, d.len(), d);
  //   请求帧: pending.insert(key,(fi,t,val));同键旧请求被覆盖 → Timeout("…无响应(被覆盖)")
  //   应答帧: rtt=t-rt → dec.sig("RTT·参数设置→应答","ms",rtt) + Info 事件
  //   通道结束: drain pending → Timeout("日志结束仍未响应")
  // MAX_EVENTS_PER_RULE 触顶 → 追加 "…(已截断)" 事件并在批处理标注
  ```
- **规则包**：`samples/rules-pack/pms-u2/rules.yaml` 已含**当前引擎可跑**的 4 条规则；扩展 schema（anchors/pairs/heartbeat）见该目录 README 与 `rules-proposed.yaml`。看门狗阈值 **3 s**（≈1.47×2.0387 s，按 2 s 设会持续误报）。
- **验收**：本日志 84 次配对（0 超时）、641 锚点；任一设置命令无应答或生命帧丢失 → 直接成事件；夹具 `gap.log` 触发看门狗。
- **依赖**：T1（for 单位）、T4（DLC 区分，否则配对会把回显当应答）。

## T9【P0】CAN FD 与错误帧解析

- **问题**：FD 行把 flags 半字节当第一个数据字节（载荷错位 1、长度多 1）；错误帧（`0x20000000` 标志或 `#X`）被当普通扩展帧。
- **位置**：`crates/core/src/ingest/candump.rs:52-56`（`let mut data = vec![flags];`）、`:58-68`（无错误帧分支）。
- **改法**：
  ```rust
  // FD: flags 单独保存不进数据
  let (flags, payload) = (after.as_bytes()[0], &after[1..]);
  let mut data = Vec::new(); parse_data_hex(payload, &mut data);
  CandLine { fd:true, flags:Some(flags), .. }
  // 错误帧: id>=0x2000_0000(CAN_ERR_FLAG) 或 payload=="X" → 不入数据流;
  //   channel.error_frames+=1; EventKind::Info("CAN 错误帧 类别 0x…")
  ```
- **验收**：夹具 `fd_err.log`：FD 行解出 4 B/ParamId=44（不是 5 B/11265）；错误帧计入 error_frames 不污染 ID 统计。补单元测试断言 FD 的 data（现有测试只断言 proto）。
- **依赖**：无。本项目是经典 CAN，此卡为通用正确性。

## T10【P1】绘图与性能

- **问题**：`Shape::line` 直连稀疏 mux 信号成斜线（`plot.rs:270`）；每帧多次全量扫描（`plot.rs:102-134/233-249/496-507`、`views.rs:605`、`main.rs:3740-3747/8783-8787/8553-8566`）；懒解码克隆整张字符串表（`dissect/mod.rs:1454`）；DBC 多处重复读盘解析（`main.rs:2784-2791/2964-3004/3123-3138/3281-3296`）。
- **改法**：CAN 信号默认阶梯线；相邻点间隔 > 序列中位间隔 N 倍则断线；选择器信号不进绘图改事件标记；利用 `t_ns` 有序二分取视口点 + 缓存抽稀；通道统计 `apply_dataset` 算一次；DBC 放 `Arc` 缓存；字段树预算用尽后不再构建字符串（带 DBC 内存多 ≈230 MB 的来源）。
- **验收**：稀疏 mux 曲线呈阶梯/断线而非斜坡；376k 帧 + v2.1 拖动视口无明显卡顿；内存较基线下降。
- **依赖**：T4/T6/T7。

## T11【P1】MCP 服务带 DBC/规则 + 过滤查询

- **问题**：`iotprobe-mcp` 分析用 `AnalyzeCfg::default()`（不带 DBC/规则，`aimcp/src/session.rs:51`）；文件源只支持 NDJSON/JSONL（`collect.rs:172-192`）；帧均匀抽稀 2000、不能按 ID/DLC/mux 过滤；无信号序列查询。
- **改法**：`read_frames` 增 `dbc`/`rules` 参数传入 `build_cfg`；文件源改走 `ingest::read_file`；增按 ID/DLC/时间窗/信号名过滤与 `get_signal_series`。
- **验收**：MCP 读 candump + v2.1 → 返回命名信号；按 `id=0x865ff11 dlc=4` 过滤能取到全部 80 条设置命令（不被抽稀掉）。
- **依赖**：T4/T7。

---

## 实施顺序与依赖图

```
T1(for单位) ─┐
T2(DBC冲突) ─┼─→ T4(DLC维度) ─→ T5(CM_) ─→ T6(mux折叠) ─→ T10(绘图/性能)
T3(CLI健壮) ─┘         │
T9(FD/错误帧) ─────────┤
                       └─→ T7(合成时间轴) ─→ T8(规则包扩展) ─→ T11(MCP)
```
建议批次：① T1+T2+T3+T9（独立、低风险）→ ② T4+T5+T6（同改 dbc.rs/dissect）→ ③ T7+T8（时间轴+规则）→ ④ T10+T11。

## 回归夹具（已写入 `samples/rules-pack/pms-u2/fixtures/`）

| 夹具 | 内容 | 当前期望 | 修复后期望 |
|---|---|---|---|
| `life_cmd_ack.log` | 生命帧 DLC8 + 回显 DLC8 + 命令 DLC4 + 应答 DLC4（带时间戳） | 命令/回显串台 | T4 后各自正确解码 |
| `no_ts.log` | 无时间戳 candump | t_ns 全 0、无提示 | T7 后合成时间轴 + "syn" 标注 |
| `fd_err.log` | CAN FD 行 + 错误帧 | FD 错位、错误帧当数据帧 | T9 后正确 |
| `gap.log` | 生命帧间隔 6 s（总线有其它帧） | timeout 规则 0 事件 | T8 后看门狗触发 |

运行：
```bat
batch_runner.exe --dir samples\rules-pack\pms-u2\fixtures --dbc <v2.1.dbc> --rules samples\rules-pack\pms-u2 --out <目录>\report.html --ext log
```
> 注意：当前 `--dir` 只扫一层；夹具都在 fixtures 根目录，可直接扫。修复 T3 后建议支持递归并排除 `--out` 所在目录。

## 给执行 AI 的约束

- 只改 `crates/` 下源码与本计划新增的 `samples/rules-pack/pms-u2/`；**不要**改 `D:\dev\tools\protocols\*.dbc`（DBC 由分析侧维护）。
- 每张卡完成后跑 `cargo test -p iotprobe-core`（及涉及 app 时 `cargo check -p iotprobe-app`），并用对应夹具验收。
- 行号会随改动漂移：动手前重新 grep 定位，以函数名/代码片段为准。
- 不要运行 GUI `iotprobe.exe` 做自动化（会挂住）；回归一律用 `batch_runner.exe`。
