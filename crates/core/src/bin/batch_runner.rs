//! 批量回归("日志的 CI"):
//! 目录/多文件扫描(递归) → 逐文件 解析+规则评估 → PASS/FAIL/WARN 判定 → 汇总 HTML 报告 + 终端摘要。
//! 判定口径(声明式、透明,随报告落盘):fault>0 = FAIL;warn 或链路质量事件>0 = WARN;否则 PASS。
//! 每文件附可折叠体检详情(DBC 覆盖/通道/事件/信号统计,复用 export::checkup_html_frag)。
//!
//! 用法:
//!   batch_runner [--dir <日志目录>](可多) [--rules <规则包目录>](可多) [--dbc x.dbc](可多)
//!                [--map map.json] [--map104 points.yaml] [--out report.html 或目录]
//!                [--ext asc,log,pcap](默认常用格式集,可带前导点) [--help]
//! 退出码:0=全 PASS;1=有 FAIL/无文件;2=用法/配置错误。
//! 无网络、无硬件依赖——适合 CI 定时任务/交付前回归。

use iotprobe_core::dissect::{analyze, AnalyzeCfg, Map104, ModbusMap};
use iotprobe_core::dbc;
use iotprobe_core::export::{self, Checkup};
use iotprobe_core::ingest;

const DEFAULT_EXTS: &[&str] = &["asc", "log", "pcap", "pcapng", "cap", "blf", "ndjson", "jsonl", "txt"];

const USAGE: &str = "用法: batch_runner --dir <日志目录>(可多) [--rules <规则包目录>](可多) [--dbc x.dbc](可多)
             [--map map.json] [--map104 points.yaml] [--out report.html 或目录]
             [--ext asc,log,pcap](默认常用格式集,可带前导点) [--help]
退出码: 0=全 PASS  1=有 FAIL/无文件  2=用法/配置错误";

struct Args {
    dirs: Vec<String>,
    rules: Vec<String>,
    dbc: Vec<String>,
    map: Option<String>,
    map104: Option<String>,
    out: String,
    exts: Vec<String>,
}

/// 取 flag 的参数值:越界/缺值 → 中文错误(T3:不再 panic)
fn value_at(args: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    *i += 1;
    args.get(*i).cloned().ok_or_else(|| format!("{flag} 缺少参数值"))
}

fn parse_args() -> Result<Args, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut a = Args {
        dirs: vec![],
        rules: vec![],
        dbc: Vec::new(),
        map: None,
        map104: None,
        out: "batch_report.html".into(),
        exts: DEFAULT_EXTS.iter().map(|s| s.to_string()).collect(),
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            "--dir" => a.dirs.push(value_at(&args, &mut i, "--dir")?),
            "--rules" => a.rules.push(value_at(&args, &mut i, "--rules")?),
            "--dbc" => a.dbc.push(value_at(&args, &mut i, "--dbc")?),
            "--map" => a.map = Some(value_at(&args, &mut i, "--map")?),
            "--map104" => a.map104 = Some(value_at(&args, &mut i, "--map104")?),
            "--out" => a.out = value_at(&args, &mut i, "--out")?,
            "--ext" => {
                let v = value_at(&args, &mut i, "--ext")?;
                a.exts = v.split(',').map(|s| s.trim().trim_start_matches('.').to_lowercase()).filter(|s| !s.is_empty()).collect();
            }
            other => return Err(format!("未知参数 {other}(支持 --dir --rules --dbc --map --map104 --out --ext --help)")),
        }
        i += 1;
    }
    if a.dirs.is_empty() {
        return Err(format!("缺少 --dir <日志目录>\n{USAGE}"));
    }
    Ok(a)
}

fn build_cfg(args: &Args) -> Result<AnalyzeCfg, String> {
    let mut cfg = AnalyzeCfg::default();
    for p in &args.dbc {
        let (text, enc) = iotprobe_core::textio::read_text(std::path::Path::new(p)).map_err(|e| format!("读 DBC {p} 失败: {e}"))?;
        if enc != "UTF-8" {
            eprintln!("提示: DBC 非 UTF-8(按 {enc} 解码): {p}");
        }
        let parsed = dbc::parse(&text);
        if parsed.msgs.is_empty() {
            return Err(format!("DBC {p} 中没有可识别的报文(BO_)"));
        }
        let label = std::path::Path::new(p).file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| p.clone());
        // 协议库多选:多 DBC 合并(与 GUI 同语义:先选优先)
        let mut acc = cfg.dbc.take().unwrap_or_default();
        let this_count = parsed.msgs.len();
        let skipped = acc.merge(parsed, &label);
        if !skipped.is_empty() {
            // T2:冲突透明化 —— 列出冲突 ID、生效方、丢弃信号数
            let lost: Vec<String> = skipped
                .iter()
                .map(|k| format!(
                    "0x{:X}{}(生效自 {},丢弃 {} 信号)",
                    k & 0x1FFF_FFFF,
                    if k >> 31 != 0 { "x" } else { "" },
                    acc.owner_of(*k),
                    acc.dropped_sigs(*k)
                ))
                .collect();
            eprintln!("警告: DBC {p} 与先前启用冲突 {} 条 → {}", skipped.len(), lost.join("、"));
            if skipped.len() == this_count {
                eprintln!("警告: DBC {p} 报文已全部被覆盖,零贡献,建议移除");
            }
        }
        cfg.dbc = Some(acc);
    }
    if let Some(p) = &args.map {
        let text = iotprobe_core::textio::read_text_simple(std::path::Path::new(p)).map_err(|e| format!("读 map {p} 失败: {e}"))?;
        cfg.map = Some(serde_json::from_str::<ModbusMap>(&text).map_err(|e| format!("map {p} 解析失败: {e}"))?);
    }
    if let Some(p) = &args.map104 {
        let text = iotprobe_core::textio::read_text_simple(std::path::Path::new(p)).map_err(|e| format!("读 map104 {p} 失败: {e}"))?;
        cfg.map104 = Some(Map104::parse(&text).map_err(|e| format!("104 点表 {p} 解析失败: {e}"))?);
    }
    for p in &args.rules {
        let pack = iotprobe_core::rules::load_pack_dir(std::path::Path::new(p)).map_err(|e| format!("规则包 {p} 加载失败: {e}"))?;
        cfg.rule_packs.push(pack);
    }
    Ok(cfg)
}

/// --out 解析:目录/无扩展名 → <目录>/batch_report.html;自动建父目录(T3:不再 panic os error 5)
fn resolve_out(out: &str) -> Result<std::path::PathBuf, String> {
    let p = std::path::Path::new(out);
    let no_ext = p.extension().map(|e| e.is_empty()).unwrap_or(true);
    let path = if p.is_dir() || no_ext { p.join("batch_report.html") } else { p.to_path_buf() };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("创建输出目录 {} 失败: {e}", parent.display()))?;
        }
    }
    Ok(path)
}

/// 递归收集日志文件(限深 8 层;排除 --out 所在目录,防报告被当输入)
fn collect_files(dirs: &[String], exts: &[String], exclude_dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    fn walk(d: &std::path::Path, exts: &[String], exclude: &std::path::Path, depth: u8, out: &mut Vec<std::path::PathBuf>) {
        if depth == 0 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(d) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                let same = p.canonicalize().ok().zip(exclude.canonicalize().ok()).map(|(a, b)| a == b).unwrap_or(false);
                if !same {
                    walk(&p, exts, exclude, depth - 1, out);
                }
            } else {
                let ext = p.extension().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default();
                if exts.iter().any(|x| x == &ext) {
                    out.push(p);
                }
            }
        }
    }
    for d in dirs {
        let dp = std::path::Path::new(d);
        if !dp.is_dir() {
            eprintln!("警告: --dir {d} 不是目录,跳过");
            continue;
        }
        walk(dp, exts, exclude_dir, 8, out);
    }
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    let cfg = build_cfg(&args)?;
    let out_path = resolve_out(&args.out)?;
    let exclude_dir = out_path.parent().map(|p| p.to_path_buf()).unwrap_or_default();

    let mut files: Vec<std::path::PathBuf> = vec![];
    collect_files(&args.dirs, &args.exts, &exclude_dir, &mut files);
    files.sort();
    files.dedup();
    if files.is_empty() {
        eprintln!("未收集到日志文件(扩展名: {})", args.exts.join(","));
        std::process::exit(1);
    }

    struct Row {
        name: String,
        frames: usize,
        span_s: f64,
        faults: u32,
        warns: u32,
        infos: u32,
        gap: u32,
        verdict: &'static str,
        top_event: String,
        /// 可折叠体检详情(DBC 覆盖/通道/事件/信号统计)
        frag: String,
    }
    let mut rows: Vec<Row> = vec![];
    let mut fails = 0usize;
    let mut warns_n = 0usize;
    for (i, f) in files.iter().enumerate() {
        let name = f.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        let src = match ingest::read_file(f) {
            Ok(s) => s,
            Err(e) => {
                rows.push(Row {
                    name: name.clone(),
                    frames: 0,
                    span_s: 0.0,
                    faults: 0,
                    warns: 0,
                    infos: 0,
                    gap: 0,
                    verdict: "FAIL",
                    top_event: e.clone(),
                    frag: format!("<p class=fault>{}</p>", html::esc(&e)),
                });
                fails += 1;
                continue;
            }
        };
        // analyze 已评估 cfg.rule_packs(加载即评估),无需再 reload。
        // T3:单文件解析 panic(损坏/异常格式触发解码器边界 bug)不中断整批 → 记 FAIL 继续。
        let ds = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| analyze(vec![src], &cfg))) {
            Ok(ds) => ds,
            Err(_) => {
                let msg = format!("解析 panic:文件可能损坏或格式异常(详见 stderr panic 定位);批次继续");
                eprintln!("警告: {name} {msg}");
                rows.push(Row {
                    name: name.clone(),
                    frames: 0,
                    span_s: 0.0,
                    faults: 0,
                    warns: 0,
                    infos: 0,
                    gap: 0,
                    verdict: "FAIL",
                    top_event: msg.clone(),
                    frag: format!("<p class=fault>{}</p>", html::esc(&msg)),
                });
                fails += 1;
                continue;
            }
        };
        let ck = Checkup::from_dataset(&ds);
        let (verdict, _why) = ck.verdict();
        let top = ds
            .events
            .iter()
            .find(|e| e.kind != iotprobe_core::model::EventKind::Info)
            .map(|e| e.detail.chars().take(80).collect())
            .unwrap_or_else(|| "-".into());
        if verdict == "FAIL" {
            fails += 1;
        } else if verdict == "WARN" {
            warns_n += 1;
        }
        // T3:复用体检卡片段(DBC 覆盖 hit/total、通道、事件 top100、信号 top30)
        let mut frag = export::checkup_html_frag(&ds, &name);
        // 规则引用信号存在性核对(报告直接回答"ParamId/P44 是否出现")
        let mut checks: Vec<String> = vec![];
        for pack in &cfg.rule_packs {
            for rule in &pack.rules {
                let Some(sig_name) = &rule.signal else { continue };
                let matched: Vec<_> = ds.signals.iter().filter(|s| s.key == *sig_name || s.key.ends_with(&format!("·{sig_name}"))).collect();
                if matched.is_empty() {
                    checks.push(format!("{} → <span class=fault>未出现</span>", html::esc(sig_name)));
                } else {
                    let pts: usize = matched.iter().map(|s| s.pts.len()).sum();
                    checks.push(format!("{} → {} 序列 / {} 点", html::esc(sig_name), matched.len(), pts));
                }
            }
        }
        if !checks.is_empty() {
            frag.push_str(&format!("<p>规则信号核对: {}</p>", checks.join(" · ")));
        }
        if !ds.warnings.is_empty() {
            frag.push_str(&format!("<p>警告: {}</p>", html::esc(&ds.warnings.join(";"))));
        }
        rows.push(Row {
            frames: ck.frames,
            span_s: ck.span_s,
            faults: ck.faults,
            warns: ck.warns,
            infos: ck.infos,
            gap: ck.gap_events,
            name,
            verdict,
            top_event: top,
            frag,
        });
        // 进度(长任务反馈)
        if (i + 1) % 10 == 0 || i + 1 == files.len() {
            eprintln!("[{}/{}] 已分析", i + 1, files.len());
        }
    }

    // 终端摘要
    println!();
    println!("=== 批量回归汇总: {} 文件 | FAIL {} | WARN {} | PASS {} ===", files.len(), fails, warns_n, files.len() - fails - warns_n);
    for r in &rows {
        let mark = match r.verdict {
            "FAIL" => "🔴",
            "WARN" => "🟠",
            _ => "🟢",
        };
        println!("{mark} {:<36} {}帧 {:.1}s fault{} warn{} gap{} — {}", r.name, r.frames, r.span_s, r.faults, r.warns, r.gap, r.top_event);
    }

    // HTML 汇总(与单文件报告同一 CSS;表格含判定列;失败文件行高亮;每文件可折叠体检详情)
    let mut h = format!(
        "<!DOCTYPE html><html lang=\"zh\"><head><meta charset=\"utf-8\"><title>批量回归汇总</title><style>{}</style></head><body>\
<h1>批量回归汇总</h1>\
<p>目录 {} 个 · 文件 {} · FAIL {} · WARN {} · PASS {} · 判定口径: fault&gt;0=FAIL,warn/链路质量&gt;0=WARN</p>\
<table><tr><th>判定</th><th>文件</th><th>帧数</th><th>跨度</th><th>fault</th><th>warn</th><th>info</th><th>链路</th><th>代表性事件</th></tr>",
        crate_css(),
        args.dirs.len(),
        files.len(),
        fails,
        warns_n,
        files.len() - fails - warns_n,
    );
    for r in &rows {
        let cls = match r.verdict {
            "FAIL" => "fault",
            "WARN" => "warn",
            _ => "info",
        };
        h.push_str(&format!(
            "<tr class={cls}><td class={cls}>{}</td><td>{}</td><td>{}</td><td>{:.1}s</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            r.verdict,
            html::esc(&r.name),
            r.frames,
            r.span_s,
            r.faults,
            r.warns,
            r.infos,
            r.gap,
            html::esc(&r.top_event),
        ));
    }
    h.push_str("</table>");
    if !cfg.rule_packs.is_empty() {
        h.push_str(&format!("<p>规则包: {}</p>", html::esc(&args.rules.join("、"))));
    }
    if !args.dbc.is_empty() {
        h.push_str(&format!("<p>DBC: {}</p>", html::esc(&args.dbc.join("、"))));
    }
    // 每文件体检详情(FAIL 默认展开)
    h.push_str("<h2>逐文件体检详情</h2>");
    for r in &rows {
        let open = if r.verdict == "FAIL" { " open" } else { "" };
        h.push_str(&format!(
            "<details{open}><summary><b>{}</b> {} — {}帧 {:.1}s · {}</summary>{}</details>",
            r.verdict,
            html::esc(&r.name),
            r.frames,
            r.span_s,
            r.top_event.chars().take(60).collect::<String>(),
            r.frag,
        ));
    }
    h.push_str(&format!("<footer>IoTProbe v{} · 生成于 {}</footer></body></html>", env!("CARGO_PKG_VERSION"), export::utc_now_str()));
    std::fs::write(&out_path, h.as_bytes()).map_err(|e| format!("写汇总报告失败: {e}"))?;
    println!("\n汇总报告 → {}", out_path.display());
    if fails > 0 {
        std::process::exit(1); // CI 语义:有 FAIL 即非零退出
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("错误: {e}");
        std::process::exit(2);
    }
}

/// batch 内联 html 工具(esc/内联 CSS 与 export 同源)
mod html {
    pub fn esc(s: &str) -> String {
        s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
    }
}

fn crate_css() -> &'static str {
    "body{font-family:'Segoe UI',system-ui,sans-serif;margin:24px;color:#222}\
h1{border-bottom:2px solid #2b6cb0;padding-bottom:4px}\
table{border-collapse:collapse;width:100%;margin:8px 0}\
th,td{border:1px solid #ccc;padding:4px 8px;text-align:left;font-size:13px}th{background:#eef}\
tr.fault td{background:#fdecec}tr.warn td{background:#fdf3e0}\
td.fault{color:#d43f3f;font-weight:600}td.warn{color:#d98c1f}td.info{color:#2e9e5b}\
details{margin:8px 0;border:1px solid #ddd;padding:6px 10px}summary{cursor:pointer}\
footer{margin-top:24px;color:#888;font-size:12px}"
}