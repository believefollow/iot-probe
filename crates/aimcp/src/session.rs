//! 工具间共享的「当前收集会话」:read_frames 收集 → query_events 分析 → export_context 导出。
//!
//! 会话语义:每次带数据源的收集(直连/文件)整体替换当前会话(单设备单通道流是主场景,
//! 替换比追加更不容易让 AI 拿到混合来源的困惑数据;文档在工具描述里写清)。
//! 分析侧复用 core 的 dissect::analyze 全管线(协议识别/事件/RTT),零拷贝共享字节(Arc<[u8]>)。

use iotprobe_core::dissect::{analyze, AnalyzeCfg};
use iotprobe_core::ingest::SourceData;
use iotprobe_core::model::{Dataset, Dir, EventKind};
use iotprobe_core::timeutil;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;

/// 一次会话(一批同源帧)
pub struct Session {
    pub records: Vec<iotprobe_core::model::Record>,
    pub labels: HashMap<u16, String>,
    pub warnings: Vec<String>,
    pub epoch_ns: Option<u64>,
    /// 收集统计(有效帧/坏行/丢帧)
    pub stats: crate::collect::LiveStats,
    /// 收集停止原因
    pub stop: crate::collect::StopReason,
    /// 数据源描述(设备名/地址/文件路径),写进导出包与工具返回
    pub source_desc: String,
    /// T11:分析配置(DBC/规则包随收集传入;缺省 default)。analyze 据此解码命名信号/评估规则。
    pub cfg: AnalyzeCfg,
}

impl Session {
    pub fn from_collect(c: crate::collect::CollectResult, source_desc: String, cfg: AnalyzeCfg) -> Self {
        Session {
            records: c.records,
            labels: c.labels,
            warnings: c.warnings,
            epoch_ns: c.epoch_ns,
            stats: c.stats,
            stop: c.stop,
            source_desc,
            cfg,
        }
    }

    /// 跑完整分析管线(协议识别 → 帧 → 事件)。记录字节是 Arc 共享,克隆廉价。
    /// T11:用会话自带的 cfg(含 DBC/规则),不再恒为 default。
    pub fn analyze(&self) -> Dataset {
        let src = SourceData {
            name: self.source_desc.clone(),
            records: self.records.clone(),
            epoch_ns: self.epoch_ns,
            warnings: self.warnings.clone(),
            chan_labels: self.labels.clone(),
        };
        analyze(vec![src], &self.cfg)
    }
}

/// 全局会话槽(None = 还没收集过)
#[derive(Default)]
pub struct SharedSession(Mutex<Option<Session>>);

impl SharedSession {
    pub fn set(&self, s: Session) {
        *self.0.lock().expect("session 锁中毒") = Some(s);
    }

    /// 对当前会话跑分析;没有会话返回 None
    pub fn with_analyze<R>(&self, f: impl FnOnce(&Session, &Dataset) -> R) -> Option<R> {
        let guard = self.0.lock().expect("session 锁中毒");
        let s = guard.as_ref()?;
        let ds = s.analyze();
        Some(f(s, &ds))
    }

    pub fn has_data(&self) -> bool {
        self.0.lock().expect("session 锁中毒").is_some()
    }

    pub fn source_desc(&self) -> Option<String> {
        self.0.lock().expect("session 锁中毒").as_ref().map(|s| s.source_desc.clone())
    }

    /// 会话元信息快照(复用会话时给工具返回用;不含记录本体)
    pub fn snapshot_meta(&self) -> SessionMeta {
        let guard = self.0.lock().expect("session 锁中毒");
        match guard.as_ref() {
            Some(s) => SessionMeta {
                records: s.records.len(),
                ok: s.stats.ok,
                bad: s.stats.bad,
                gaps: s.stats.gaps,
                epoch_ns: s.epoch_ns,
                warnings: s.warnings.iter().take(20).cloned().collect(),
                source_desc: s.source_desc.clone(),
                stop_label: s.stop.label(),
                stop_text: s.stop.text(),
            },
            None => SessionMeta::default(),
        }
    }
}

/// 会话元信息(工具返回的统计字段)
#[derive(Debug, Clone, Default)]
pub struct SessionMeta {
    pub records: usize,
    pub ok: u64,
    pub bad: u64,
    pub gaps: u64,
    pub epoch_ns: Option<u64>,
    pub warnings: Vec<String>,
    pub source_desc: String,
    pub stop_label: &'static str,
    pub stop_text: &'static str,
}

// ---------- 渲染:Dataset → MCP 返回的 JSON ----------

/// 返回帧列表上限(保护 AI 上下文窗口;超出抽稀并标注)
pub const RENDER_MAX_FRAMES: usize = 2000;
/// 返回事件列表上限
pub const RENDER_MAX_EVENTS: usize = 200;

/// 事件时间:有墙钟锚点用墙钟,否则相对秒
fn fmt_time(epoch_ns: Option<u64>, t_ns: u64) -> String {
    match epoch_ns {
        Some(e) => timeutil::fmt_wall_ns(e.saturating_add(t_ns)),
        None => timeutil::fmt_rel_ns(t_ns),
    }
}

/// 帧 → JSON(ts/通道/方向/hex/解析摘要;frame_no 是全局下标,与 query_events 的证据帧号一致)
pub fn frame_json(ds: &Dataset, i: usize) -> Value {
    let f = &ds.frames[i];
    let rec = &ds.records[f.record as usize];
    let start = (f.off as usize).min(rec.data.len());
    let end = ((f.off + f.len) as usize).min(rec.data.len());
    let hex = rec.data[start..end]
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    json!({
        "frame_no": i,
        "t_rel": timeutil::fmt_rel_ns(f.t_ns),
        "t_wall": ds.epoch_ns.map(|e| timeutil::fmt_wall_ns(e.saturating_add(f.t_ns))),
        "channel": ds.channel_label(f.source, f.channel),
        "dir": f.dir.label(),
        "proto": f.proto.label(),
        "bytes": f.len,
        "ts_src": f.ts_src.label(),
        "gap_n": f.gap_n,
        "seq": f.seq,
        "hex": hex,
        "summary": f.summary,
    })
}

/// 帧列表(最多 RENDER_MAX_FRAMES 条;返回 抽稀后的列表 + 是否抽稀)
pub fn frames_json(ds: &Dataset) -> (Vec<Value>, bool) {
    let total = ds.frames.len();
    let sampled = total > RENDER_MAX_FRAMES;
    let mut out = Vec::with_capacity(total.min(RENDER_MAX_FRAMES));
    if sampled {
        // 均匀抽稀:保首尾,步进采样
        let step = total as f64 / RENDER_MAX_FRAMES as f64;
        for k in 0..RENDER_MAX_FRAMES {
            out.push(frame_json(ds, ((k as f64 * step) as usize).min(total - 1)));
        }
    } else {
        for i in 0..total {
            out.push(frame_json(ds, i));
        }
    }
    (out, sampled)
}

/// T11:按 ID/DLC/时间窗过滤帧后再渲染(过滤先于抽稀 → 少量匹配帧不会被均匀抽稀丢掉)。
/// 返回 (列表, 匹配总数, 是否抽稀)。id 形如 "0x865ff11"(按 29 位 ID 相等匹配)。
pub fn frames_json_filtered(
    ds: &Dataset,
    id: Option<&str>,
    dlc: Option<u8>,
    t_from: Option<f64>,
    t_to: Option<f64>,
) -> (Vec<Value>, usize, bool) {
    let id_want = id.and_then(|s| u32::from_str_radix(s.trim().trim_start_matches("0x").trim_end_matches('x'), 16).ok());
    let mut idxs: Vec<usize> = vec![];
    for (i, f) in ds.frames.iter().enumerate() {
        if let Some(w) = id_want {
            let raw = ds.records.get(f.record as usize).and_then(|r| r.can_id);
            if raw.map(|r| r & 0x1FFF_FFFF) != Some(w) {
                continue;
            }
        }
        if let Some(d) = dlc {
            if f.len != d as u32 {
                continue;
            }
        }
        let ts = f.t_ns as f64 / 1e9;
        if t_from.map(|a| ts < a).unwrap_or(false) || t_to.map(|b| ts > b).unwrap_or(false) {
            continue;
        }
        idxs.push(i);
    }
    let total = idxs.len();
    let sampled = total > RENDER_MAX_FRAMES;
    let out = if sampled {
        let step = total as f64 / RENDER_MAX_FRAMES as f64;
        (0..RENDER_MAX_FRAMES).map(|k| frame_json(ds, idxs[((k as f64 * step) as usize).min(total - 1)])).collect()
    } else {
        idxs.iter().map(|&i| frame_json(ds, i)).collect()
    };
    (out, total, sampled)
}

/// T11:信号序列查询(按信号名匹配 key 全等或 ·后缀;时间窗可选;点数超限抽稀并标注)。
pub fn signal_series_json(ds: &Dataset, name: &str, t_from: Option<f64>, t_to: Option<f64>, max_pts: usize) -> Value {
    let matched: Vec<&iotprobe_core::model::Series> = ds
        .signals
        .iter()
        .filter(|s| s.key == name || s.key.ends_with(&format!("·{name}")))
        .collect();
    let mut series_out = vec![];
    for s in matched {
        let pts: Vec<&(u64, f64, u32)> = s
            .pts
            .iter()
            .filter(|(t, _, _)| {
                let ts = *t as f64 / 1e9;
                !t_from.map(|a| ts < a).unwrap_or(false) && !t_to.map(|b| ts > b).unwrap_or(false)
            })
            .collect();
        let total = pts.len();
        let sampled = total > max_pts;
        let sel: Vec<&(u64, f64, u32)> = if sampled {
            let step = total as f64 / max_pts as f64;
            (0..max_pts).map(|k| pts[((k as f64 * step) as usize).min(total - 1)]).collect()
        } else {
            pts
        };
        series_out.push(json!({
            "key": s.key,
            "unit": s.unit,
            "points_total": total,
            "points_returned": sel.len(),
            "sampled": sampled,
            "mux_of": s.mux_of.as_ref().map(|(n, v)| json!({"selector": n, "value": v})),
            "points": sel.iter().map(|(t, v, fi)| json!({
                "t_rel": timeutil::fmt_rel_ns(*t), "t_ns": t, "value": v, "frame_no": fi,
            })).collect::<Vec<_>>(),
        }));
    }
    json!({ "signal": name, "matched_series": series_out.len(), "series": series_out })
}

/// 事件列表(kind 子串过滤可选;返回 (列表, 过滤后总数, 是否抽稀))
pub fn events_json(ds: &Dataset, kind_filter: Option<&str>, max_out: usize) -> (Vec<Value>, usize, bool) {
    let matched: Vec<(usize, &iotprobe_core::model::Event)> = ds
        .events
        .iter()
        .enumerate()
        .filter(|(_, e)| match kind_filter {
            Some(k) if !k.is_empty() => {
                // 类型中英文都可过滤:kind 中文标签 / 契约码 / detail 都参与匹配
                e.kind.label().contains(k) || e.kind.diag_code().contains(k) || e.detail.contains(k)
            }
            _ => true,
        })
        .collect();
    let total = matched.len();
    let sampled = total > max_out;
    let mut out = Vec::new();
    for &(i, e) in matched.iter().take(max_out) {
        // 证据帧:core 事件自带引用优先;日志收尾 Timeout / 流丢段不带 frame(core 行为),
        // 这里按时间就近推断(frame_source=inferred),AI 结论可回跳验证。
        let (frame, frame_source) = match e.frame {
            Some(f) => (Some(f), "event"),
            None => {
                let fb = match e.kind {
                    EventKind::Timeout => ds.frames.iter().rposition(|f| {
                        f.source == e.source && f.channel == e.channel && f.dir == Dir::Tx && f.t_ns <= e.t_ns
                    }),
                    EventKind::StreamDrop => ds.frames.iter().position(|f| {
                        f.source == e.source && f.channel == e.channel && f.t_ns >= e.t_ns
                    }),
                    _ => None,
                };
                (fb.map(|x| x as u32), if fb.is_some() { "inferred" } else { "none" })
            }
        };
        out.push(json!({
            "no": i,
            "kind": e.kind.label(),
            "kind_code": e.kind.diag_code(),
            "level": e.kind.diag_level(),
            "rule": e.rule.as_ref().map(|r| json!({"pack": r.pack, "rule_id": r.rule_id, "level": r.level})),
            "time": fmt_time(ds.epoch_ns, e.t_ns),
            "t_rel": timeutil::fmt_rel_ns(e.t_ns),
            "channel": ds.channel_label(e.source, e.channel),
            "detail": e.detail,
            "frame": frame,
            "frame_source": frame_source,
            "evidence": frame.map(|fi| format!("read_frames 结果的 frames[{fi}](frame_no={fi},{frame_source})")),
        }));
    }
    (out, total, sampled)
}

/// 通道概览
pub fn channels_json(ds: &Dataset) -> Vec<Value> {
    ds.channels
        .iter()
        .map(|c| {
            let n = ds.frames.iter().filter(|f| f.source == c.source && f.channel == c.id).count();
            json!({
                "label": c.label,
                "proto": c.proto.label(),
                "ts_src": c.ts_src.label(),
                "ts_level": c.ts_src.level(),
                "frames": n,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use iotprobe_core::dissect::{analyze, AnalyzeCfg};

    /// n 条 0x0865FF11 DLC4 设置命令(ParamId 44=100)+ 间隔填充帧,candump 格式 + 最小 DBC
    fn ds_with_cmds(n: usize) -> Dataset {
        let mut text = String::new();
        for k in 0..n {
            let t = k as f64 * 0.01;
            text.push_str(&format!("({t:.6}) can0 0865FF11 [4] 2C 00 64 00\n"));
            text.push_str(&format!("({:.6}) can0 100111FD [8] 00 00 00 00 00 00 00 00\n", t + 0.005));
        }
        let mut recs = vec![];
        let mut labels = HashMap::new();
        let mut epoch = None;
        let mut warns = vec![];
        iotprobe_core::ingest::candump::parse(&text, &mut recs, &mut labels, &mut epoch, &mut warns);
        let src = SourceData { name: "t".into(), records: recs, epoch_ns: epoch, warnings: warns, chan_labels: labels };
        let id = 0x0865FF11u32 | 0x8000_0000;
        let dbc_text = format!(
            "BO_ {id} ParamCmd_Common: 4 DSP\n SG_ ParamId : 0|16@1+ (1,0) [0|65535] \"\" DSP\n SG_ P44_Active_power_setpoint : 16|16@1+ (1,0) [-32768|32767] \"\" DSP\n"
        );
        let cfg = AnalyzeCfg { dbc: Some(iotprobe_core::dbc::parse(&dbc_text)), ..Default::default() };
        analyze(vec![src], &cfg)
    }

    #[test]
    fn filter_id_dlc_returns_all_not_sampled() {
        // T11 验收:id=0x865ff11 dlc=4 取到全部 80 条设置命令,不被抽稀
        let ds = ds_with_cmds(80);
        let (frames, total, sampled) = frames_json_filtered(&ds, Some("0x865ff11"), Some(4), None, None);
        assert_eq!(total, 80);
        assert_eq!(frames.len(), 80);
        assert!(!sampled, "80 条 ≤2000 不应抽稀");
        assert!(frames[0]["summary"].as_str().unwrap().contains("P44_Active_power_setpoint"), "命名信号应进 summary");
        // dlc 过滤区分:填充帧是 DLC8,命令 DLC4
        let (_, total8, _) = frames_json_filtered(&ds, Some("0x100111fd"), Some(8), None, None);
        assert_eq!(total8, 80);
    }

    #[test]
    fn signal_series_named_and_mux() {
        let ds = ds_with_cmds(80);
        let v = signal_series_json(&ds, "P44_Active_power_setpoint", None, None, 2000);
        assert_eq!(v["matched_series"], 1);
        assert_eq!(v["series"][0]["points_total"], 80);
        assert_eq!(v["series"][0]["points"][0]["value"], 100.0);
        // 时间窗过滤
        let v2 = signal_series_json(&ds, "P44_Active_power_setpoint", Some(0.1), Some(0.2), 2000);
        let pts = v2["series"][0]["points_total"].as_u64().unwrap();
        assert!(pts > 0 && pts < 80, "时间窗应缩小点数: {pts}");
    }
}
