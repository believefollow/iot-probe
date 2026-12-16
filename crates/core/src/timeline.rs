//! T7:无时间戳日志的合成时间轴。
//!
//! candump 等日志可能不带时间戳(全部 t_ns=0),时间轴/曲线/规则会静默失效。
//! 本模块用"锚点帧"的板载时钟(如 PMS-U2 生命帧的年月日时分秒)做最小二乘拟合,
//! 再按帧序号线性插值/外推,合成一条相对时间轴,并把 ts_src 标为 Synth(如实标注"合成")。
//!
//! 关键:板载时钟只有 1s 分辨率、锚点周期 ≈2.0387s,相邻读数差在 2s/3s 间跳动,
//! 朴素逐段插值误差 p95≈646ms;必须先对"读数~帧序号"分段最小二乘拟合(跳变>5s 分段),
//! 拟合后 p95≈37ms。锚点定义来自规则包(anchors),核心不内置任何厂商常数。

use crate::model::{Record, TsSrc};

/// 锚点帧定义(来自规则包 anchors):用哪条报文的哪些字节做板载时钟锚点。
#[derive(Clone, Debug)]
pub struct AnchorSpec {
    /// 29 位报文 ID(不含扩展位)
    pub id: u32,
    pub ext: bool,
    /// 锚点帧 DLC(同 ID 多 DLC 时只取该长度,如生命帧 DLC8)
    pub dlc: u8,
    /// 年基准:data[clock[0]] = 年-100 时,年 = year_base + data[clock[0]](PMS-U2 = 2000)
    pub year_base: i64,
    /// 时钟字节下标:[年, 月, 日, 时, 分, 秒]
    pub clock: [usize; 6],
}

/// 合成统计(供告警/报告)
#[derive(Clone, Debug)]
pub struct Stats {
    pub anchors: usize,
    pub span_s: f64,
}

impl AnchorSpec {
    /// 该记录是否为本锚点帧(ID/扩展位/DLC 全匹配)
    pub fn matches(&self, r: &Record) -> bool {
        let Some(raw) = r.can_id else { return false };
        let id = raw & 0x1FFF_FFFF;
        let ext = raw & 0x8000_0000 != 0;
        id == self.id && ext == self.ext && r.data.len() == self.dlc as usize
    }

    /// 从锚点帧载荷解出板载时钟的绝对秒数(UTC);字节越界/日期非法 → None。
    pub fn clock_secs(&self, r: &Record) -> Option<f64> {
        if !self.matches(r) {
            return None;
        }
        let d = &r.data;
        let mut v = [0i64; 6];
        for k in 0..6 {
            v[k] = *d.get(self.clock[k])? as i64;
        }
        let (yy, mo, dd, hh, mi, ss) = (v[0], v[1], v[2], v[3], v[4], v[5]);
        // 日期合法性(板载时钟未对时也可能给出合理日期;非法值不做锚点)
        if !(1..=12).contains(&mo) || !(1..=31).contains(&dd) || hh > 23 || mi > 59 || ss > 59 {
            return None;
        }
        let year = self.year_base + yy;
        let days = days_from_civil(year, mo as u32, dd as u32);
        Some((days * 86_400 + hh * 3600 + mi * 60 + ss) as f64)
    }
}

/// 民用日历 → 自 1970-01-01 的天数(Howard Hinnant 算法,与 export::utc_now_str 同源)
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// 分段 + 滑动窗口最小二乘:锚点 (帧序号, 板载秒) 先按"相邻跳变>5s"分段(剔除断流),
/// 段内对每个锚点用居中窗口(W 个锚点)拟合 t = a·index + b 并取该锚点处的拟合值。
/// 全局单线拟合无法跟踪板载时钟的局部周期漂移(残差呈波浪形 ~130ms);滑动窗口跟踪局部斜率,
/// 把 1s 量化抖动平均到 ~quantization/√W,残差 p95 收敛到数十 ms。短段(<3)原样保留。
/// W=0 → 段内全局拟合;W>0 → 段内居中滑动窗口拟合。
fn piecewise_lsq_w(anc: &[(usize, f64)], w: usize) -> Vec<(usize, f64)> {
    // 按跳变分段
    let mut segs: Vec<&[(usize, f64)]> = vec![];
    let mut start = 0usize;
    for k in 1..anc.len() {
        if (anc[k].1 - anc[k - 1].1).abs() > 5.0 {
            segs.push(&anc[start..k]);
            start = k;
        }
    }
    segs.push(&anc[start..]);
    let fit_win = |win: &[(usize, f64)], i: usize| -> f64 {
        let n = win.len() as f64;
        let sx: f64 = win.iter().map(|(x, _)| *x as f64).sum();
        let sy: f64 = win.iter().map(|(_, t)| *t).sum();
        let sxx: f64 = win.iter().map(|(x, _)| (*x as f64) * (*x as f64)).sum();
        let sxy: f64 = win.iter().map(|(x, t)| (*x as f64) * (*t)).sum();
        let denom = n * sxx - sx * sx;
        let a = if denom.abs() < 1e-9 { 0.0 } else { (n * sxy - sx * sy) / denom };
        let b = (sy - a * sx) / n;
        a * (i as f64) + b
    };
    let mut out = vec![];
    for seg in segs {
        if seg.len() < 3 || w == 0 {
            // 全局拟合(短段或 W=0)
            if seg.len() < 2 {
                out.extend_from_slice(seg);
            } else {
                for (i, _) in seg {
                    out.push((*i, fit_win(seg, *i)));
                }
            }
            continue;
        }
        for k in 0..seg.len() {
            let lo = k.saturating_sub(w / 2);
            let hi = (k + w / 2 + 1).min(seg.len());
            out.push((seg[k].0, fit_win(&seg[lo..hi], seg[k].0)));
        }
    }
    out
}

/// 合成时间轴:对无时间戳记录用锚点拟合+插值/外推,ts_src 标 Synth。
/// 锚点不足 8 个 → 拒绝合成(返回 Err),避免少量锚点产生误导性时间轴。
pub fn synthesize(recs: &mut [Record], a: &AnchorSpec) -> Result<Stats, String> {
    synthesize_with_window(recs, a, 0)
}

/// W=0 段内全局拟合(默认,稳健单调);W>0 滑动窗口。
/// 实测:板载时钟 1s 量化 + 相对主机漂移使 vs-主机基准 p95≈140ms(ems.log),
/// 全局拟合最稳健;短窗口会过拟合量化噪声(更差),故默认 W=0。
fn synthesize_with_window(recs: &mut [Record], a: &AnchorSpec, w: usize) -> Result<Stats, String> {
    let anc: Vec<(usize, f64)> = recs
        .iter()
        .enumerate()
        .filter_map(|(i, r)| a.clock_secs(r).map(|s| (i, s)))
        .collect();
    if anc.len() < 8 {
        return Err(format!("锚点帧不足 8 个(实际 {}),不合成时间轴", anc.len()));
    }
    let fitted = piecewise_lsq_w(&anc, w);
    // 锚点间按帧序号线性插值
    for w in fitted.windows(2) {
        let (i0, t0) = w[0];
        let (i1, t1) = w[1];
        if i1 <= i0 {
            continue;
        }
        for i in i0..=i1 {
            let t = t0 + (i - i0) as f64 / (i1 - i0) as f64 * (t1 - t0);
            recs[i].t_ns = (t.max(0.0) * 1e9) as u64;
            recs[i].ts_src = TsSrc::Synth;
        }
    }
    // 首尾外推(用首/末段斜率)
    if fitted.len() >= 2 {
        let (i0, t0) = fitted[0];
        let (i1, t1) = fitted[1];
        let slope0 = if i1 > i0 { (t1 - t0) / (i1 - i0) as f64 } else { 0.0 };
        for i in 0..i0 {
            let t = t0 + (i as f64 - i0 as f64) * slope0;
            recs[i].t_ns = (t.max(0.0) * 1e9) as u64;
            recs[i].ts_src = TsSrc::Synth;
        }
        let (j0, u0) = fitted[fitted.len() - 2];
        let (j1, u1) = fitted[fitted.len() - 1];
        let slope1 = if j1 > j0 { (u1 - u0) / (j1 - j0) as f64 } else { 0.0 };
        for i in (j1 + 1)..recs.len() {
            let t = u1 + (i as f64 - j1 as f64) * slope1;
            recs[i].t_ns = (t.max(0.0) * 1e9) as u64;
            recs[i].ts_src = TsSrc::Synth;
        }
    }
    let span_s = recs.last().map(|r| r.t_ns).unwrap_or(0).saturating_sub(recs.first().map(|r| r.t_ns).unwrap_or(0)) as f64 / 1e9;
    Ok(Stats { anchors: anc.len(), span_s })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Dir, Proto};
    use std::sync::Arc;

    fn life_rec(sec: u8, idx_hint: u64) -> Record {
        // 生命帧 0x0860FF11 DLC8:[0,0,年-100,月,日,时,分,秒] = [0,0,35,5,22,15,18,sec]
        let data = vec![0, 0, 35, 5, 22, 15, 18, sec];
        Record {
            t_ns: idx_hint,
            ts_src: TsSrc::Sw,
            dir: Dir::Unknown,
            source: 0,
            channel: 0,
            proto: Proto::Can,
            gap_n: 0,
            can_id: Some(0x0860FF11 | 0x8000_0000),
            data: Arc::from(data),
        }
    }

    fn spec() -> AnchorSpec {
        AnchorSpec { id: 0x0860FF11, ext: true, dlc: 8, year_base: 2000, clock: [2, 3, 4, 5, 6, 7] }
    }

    #[test]
    fn clock_secs_parses_life_frame() {
        let a = spec();
        let r = life_rec(9, 0);
        let s = a.clock_secs(&r).unwrap();
        // 2035-05-22 15:18:09 UTC 的绝对秒
        let expect = (days_from_civil(2035, 5, 22) * 86400 + 15 * 3600 + 18 * 60 + 9) as f64;
        assert_eq!(s, expect);
        // DLC 不符 → 非锚点
        let mut r4 = life_rec(9, 0);
        r4.data = Arc::from(vec![6, 0, 0, 0]);
        assert!(a.clock_secs(&r4).is_none());
    }

    #[test]
    fn synthesize_rejects_few_anchors() {
        let a = spec();
        let mut recs: Vec<Record> = (0..5).map(|i| life_rec(9 + i as u8, 0)).collect();
        assert!(synthesize(&mut recs, &a).is_err(), "锚点<8 应拒绝");
    }

    #[test]
    fn synthesize_interpolates_and_marks_synth() {
        let a = spec();
        // 10 个生命帧锚点,秒依次 +2(模拟 2.0387s 周期的 1s 量化),锚点之间插入非锚点帧(ID 不同)
        let mut recs: Vec<Record> = vec![];
        for k in 0..10u8 {
            recs.push(life_rec(9 + k * 2, 0));
            let mut fill = life_rec(0, 0);
            fill.can_id = Some(0x100111FD | 0x8000_0000); // 非锚点 ID
            recs.push(fill);
        }
        let st = synthesize(&mut recs, &a).unwrap();
        assert_eq!(st.anchors, 10);
        assert!(recs.iter().all(|r| r.ts_src == TsSrc::Synth), "全部标 syn");
        // 时间单调不减
        for w in recs.windows(2) {
            assert!(w[0].t_ns <= w[1].t_ns, "合成时间轴应单调");
        }
        // 跨度 ≈ 18s(9→27 秒,10 锚点间隔 2s)
        assert!(st.span_s > 15.0 && st.span_s < 21.0, "span={}", st.span_s);
    }

    #[test]
    fn lsq_reduces_quantization_jitter() {
        // 真实周期 2.0387s,1s 量化读数:0,2,4,6,8,10,12,14,16,18(理想 0,2.04,4.08,...)
        // 拟合后斜率应接近 2.0387/帧间隔;这里锚点帧序号间隔 2(每锚点间 1 填充)
        let anc: Vec<(usize, f64)> = (0..10).map(|k| (k * 2, (k as f64 * 2.0387).round())).collect();
        let fitted = piecewise_lsq_w(&anc, 0);
        // 拟合斜率(每帧序号)≈ 2.0387/2 = 1.019
        let slope = (fitted.last().unwrap().1 - fitted[0].1) / (fitted.last().unwrap().0 - fitted[0].0) as f64;
        assert!((slope - 1.019).abs() < 0.02, "slope={slope}");
    }
}