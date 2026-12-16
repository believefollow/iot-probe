//! MCP server 本体:四个读类工具 + serbox-expert 提示词,rmcp stdio 传输。
//!
//! 权限模型(设计文档 §3):第一版全部只读 ✅;写类工具(send_frame/config_channel)等
//! serbox 控制面(3334)就绪后在控制面任务里解锁,这里不放桩。

use crate::collect::{self, CollectResult};
use crate::config::{self, AiGateConfig};
use crate::session::{self, SharedSession};
use iotprobe_core::dissect::AnalyzeCfg;
use iotprobe_core::model::Dataset;
use rmcp::handler::server::router::prompt::PromptRouter;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolResponse, CallToolResult, ContentBlock, GetPromptResult, Implementation,
    InitializeResult, PromptMessage, Role, ServerCapabilities, ServerConfig,
};
use rmcp::{prompt, prompt_handler, prompt_router, tool, tool_handler, tool_router, ErrorData as McpError, ServerHandler};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};

/// 提示词包(编译期打进二进制;MCP prompts/get 与 ai-setup 都用它)
pub const SERBOX_EXPERT_PROMPT: &str = include_str!("../prompts/serbox-expert.md");

/// 服务器 instructions(MCP initialize 时给客户端的用法提示)
pub const SERVER_INSTRUCTIONS: &str = "iot-probe ai-gate:串口/CAN 总线数据接入与排故(第一版全部只读)。\
开场先 list_devices;排查故障按 query_events → read_frames → 假设 → 建议验证 的顺序;\
结论必须带帧号(frame_no)引用。调用 prompt serbox-expert 可获取完整总线专家打法。\
会话语义:read_frames 的收集结果会成为 query_events/export_context 的当前会话(整体替换)。";

/// 成功结果:JSON 文本作为唯一 text content
fn text_response(json_text: String) -> Result<CallToolResponse, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(json_text)]).into())
}

/// 工具级错误(MCP 规范:执行失败 → isError=true + 可读文本,不要用协议错误吞掉消息)
fn error_response(msg: impl Into<String>) -> Result<CallToolResponse, McpError> {
    Ok(CallToolResult::error(vec![ContentBlock::text(msg.into())]).into())
}

// ---------- 工具入参 schema(schemars 生成;serde 文档注释进 schema 描述) ----------

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ListDevicesParams {}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ReadFramesParams {
    /// 设备名:ai-gate.json 里 devices[].name,自动解析出 TCP 地址;与 tcp/file 三选一
    #[serde(default)]
    pub device: Option<String>,
    /// 直连地址 host:port(serbox NDJSON 帧流,固定 TCP 3333);与 device/file 三选一
    #[serde(default)]
    pub tcp: Option<String>,
    /// 回放文件路径(.ndjson/.jsonl 录制文件,与实时同一解析器);与 device/tcp 三选一
    #[serde(default)]
    pub file: Option<String>,
    /// 最多收集帧数(默认 200,上限 100000;达到即断开/截断)
    #[serde(default)]
    pub max_frames: Option<usize>,
    /// 最长收集秒数(TCP 默认 10s;连续 3s 无新数据也会提前返回;文件源忽略此参数)
    #[serde(default)]
    pub seconds: Option<f64>,
    /// T11:DBC 文件路径(随收集载入,帧摘要解出命名信号;支持 candump/asc 等日志)
    #[serde(default)]
    pub dbc: Option<String>,
    /// T11:规则包目录(含 rules.yaml;随收集载入并评估,产出规则事件/合成时间轴)
    #[serde(default)]
    pub rules: Option<String>,
    /// T11:按 CAN ID 过滤(如 "0x865ff11",29 位相等匹配);过滤先于抽稀,少量匹配不被丢掉
    #[serde(default)]
    pub id: Option<String>,
    /// T11:按 DLC 过滤(如 4;同 ID 多 DLC 时区分命令/生命帧)
    #[serde(default)]
    pub dlc: Option<u8>,
    /// T11:时间窗起(相对秒)
    #[serde(default)]
    pub t_from: Option<f64>,
    /// T11:时间窗止(相对秒)
    #[serde(default)]
    pub t_to: Option<f64>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct QueryEventsParams {
    /// 数据源:设备名(等价 read_frames 的 device);不给则分析当前会话已收集的帧
    #[serde(default)]
    pub device: Option<String>,
    /// 数据源:直连地址 host:port
    #[serde(default)]
    pub tcp: Option<String>,
    /// 数据源:回放文件路径(.ndjson/.jsonl)
    #[serde(default)]
    pub file: Option<String>,
    /// 事件类型过滤(子串匹配,中英文皆可):如 "Timeout"/"校验"/"丢帧"/"CRC";不过滤给全部
    #[serde(default)]
    pub kind: Option<String>,
    /// 最多返回事件数(默认 200)
    #[serde(default)]
    pub max_events: Option<usize>,
    /// 配合数据源收集时的帧数上限(默认 200)
    #[serde(default)]
    pub max_frames: Option<usize>,
    /// 配合数据源收集时的时长上限(TCP 默认 10s)
    #[serde(default)]
    pub seconds: Option<f64>,
    /// T11:DBC 文件路径(随收集载入)
    #[serde(default)]
    pub dbc: Option<String>,
    /// T11:规则包目录(随收集载入并评估)
    #[serde(default)]
    pub rules: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ExportContextParams {
    /// 输出文件路径(绝对路径);缺省写到 ai-gate.json 所在目录(没有则当前目录)的 ai-gate-export/context-<时间戳>.json
    #[serde(default)]
    pub path: Option<String>,
}

/// T11:信号序列查询入参
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct GetSignalSeriesParams {
    /// 信号名(全等或 ·后缀匹配,如 "P44_Active_power_setpoint" 或 "RTT·参数设置→应答")
    pub signal: String,
    /// 数据源:回放/日志文件路径(给则先收集替换会话;支持 candump/asc 等)
    #[serde(default)]
    pub file: Option<String>,
    /// T11:DBC 文件路径(配合 file 载入,解出命名信号)
    #[serde(default)]
    pub dbc: Option<String>,
    /// T11:规则包目录(配合 file 载入)
    #[serde(default)]
    pub rules: Option<String>,
    /// 时间窗起(相对秒)
    #[serde(default)]
    pub t_from: Option<f64>,
    /// 时间窗止(相对秒)
    #[serde(default)]
    pub t_to: Option<f64>,
    /// 每序列最多返回点数(默认 2000,超限抽稀并标注)
    #[serde(default)]
    pub max_points: Option<usize>,
    /// 配合 file 收集时的帧数上限(默认 100000,信号查询宜取全量)
    #[serde(default)]
    pub max_frames: Option<usize>,
}

// ---------- MCP Server ----------

/// ai-gate MCP 服务。所有状态 = 一个共享会话槽;工具都是读操作 + 本地文件写(仅 export_context)。
pub struct AimcpServer {
    session: SharedSession,
    tool_router: ToolRouter<Self>,
    prompt_router: PromptRouter<Self>,
}

/// 数据源寻址(工具共用):file > tcp > device
enum Source {
    File(String),
    Tcp(String),
    Device(String),
}

impl Source {
    fn from_parts(device: Option<&str>, tcp: Option<&str>, file: Option<&str>) -> Option<Source> {
        if let Some(f) = file {
            return Some(Source::File(f.to_string()));
        }
        if let Some(t) = tcp {
            return Some(Source::Tcp(t.to_string()));
        }
        device.map(|d| Source::Device(d.to_string()))
    }
}

impl AimcpServer {
    pub fn new() -> Self {
        Self {
            session: SharedSession::default(),
            tool_router: Self::tool_router(),
            prompt_router: Self::prompt_router(),
        }
    }

    /// 收集并写入共享会话(整体替换)。调用方保证 src 存在。
    /// T11:dbc/rules 随收集载入分析配置(命名信号解码 + 规则评估 + 合成时间轴)。
    fn collect_into_session(
        &self,
        src: Source,
        max_frames: Option<usize>,
        seconds: Option<f64>,
        dbc: Option<&str>,
        rules: Option<&str>,
    ) -> Result<(CollectResult, String), String> {
        let (r, desc) = match &src {
            Source::File(path) => {
                let r = collect::collect_file(std::path::Path::new(path), max_frames, None)?;
                (r, format!("file:{path}"))
            }
            Source::Tcp(addr) => {
                let r = collect::collect_tcp(addr, max_frames, seconds, None)?;
                (r, format!("tcp:{addr}"))
            }
            Source::Device(name) => {
                let cfg = match config::load()? {
                    Some((_, c)) => c,
                    None => return Err(format!(
                        "未找到 ai-gate.json,无法按设备名 {name:?} 寻址。可让用户在 iot-probe 同目录创建配置,或改用 tcp 参数直连"
                    )),
                };
                let dev = config::find_device(&cfg, name)
                    .ok_or_else(|| format!("ai-gate.json 里没有设备 {name:?};现有:{}", list_names(&cfg)))?;
                let r = collect::collect_tcp(&dev.tcp, max_frames, seconds, Some(name))?;
                (r, format!("device:{name} (tcp:{})", dev.tcp))
            }
        };
        let cfg = build_cfg(dbc, rules)?;
        self.session.set(session::Session::from_collect(r.clone(), desc.clone(), cfg));
        Ok((r, desc))
    }

    // ---- 工具内部实现(阻塞收集 + 一次 analyze,输出 JSON Value) ----

    fn do_list_devices() -> Result<Value, String> {
        match config::load()? {
            Some((path, cfg)) => Ok(json!({
                "count": cfg.devices.len(),
                "config_path": path.display().to_string(),
                "devices": cfg.devices.iter().map(|d| json!({
                    "name": d.name,
                    "tcp": d.tcp,
                })).collect::<Vec<_>>(),
            })),
            None => Ok(json!({
                "count": 0,
                "config_path": null,
                "devices": [],
                "hint": "未找到 ai-gate.json。可在 iot-probe 同目录(或当前工作目录/可执行文件目录)创建:{\"devices\":[{\"name\":\"serbox-1\",\"tcp\":\"192.168.1.50:3333\"}]};之后 read_frames(device=\"serbox-1\") 即可寻址。没有配置也可以直接用 read_frames 的 tcp 参数直连 host:3333。",
            })),
        }
    }

    /// 读帧:有数据源参数先收集;都缺时沿用当前会话(便于复查),会话为空才报错
    fn do_read_frames(&self, p: ReadFramesParams) -> Result<Value, String> {
        let (collected, parsed_ok, bad_lines, gaps, epoch, warns, desc, stop_label, stop_text) =
            match Source::from_parts(p.device.as_deref(), p.tcp.as_deref(), p.file.as_deref()) {
                Some(src) => {
                    let (r, desc) = self.collect_into_session(src, p.max_frames, p.seconds, p.dbc.as_deref(), p.rules.as_deref())?;
                    (
                        r.records.len(),
                        r.stats.ok,
                        r.stats.bad,
                        r.stats.gaps,
                        r.epoch_ns,
                        r.warnings_capped(20),
                        desc,
                        r.stop.label(),
                        r.stop.text(),
                    )
                }
                None if self.session.has_data() => {
                    let s = self.session.snapshot_meta();
                    (s.records, s.ok, s.bad, s.gaps, s.epoch_ns, s.warnings, s.source_desc, s.stop_label, s.stop_text)
                }
                None => return Err("没有指定数据源(device/tcp/file),且当前会话为空;请给出数据源参数".into()),
            };
        let (id, dlc, t_from, t_to) = (p.id.clone(), p.dlc, p.t_from, p.t_to);
        let filtered = id.is_some() || dlc.is_some() || t_from.is_some() || t_to.is_some();
        self.session
            .with_analyze(|_s, ds: &Dataset| {
                // T11:有过滤条件 → 过滤先于抽稀(少量匹配帧全返回);否则均匀抽稀
                let (frames, total_matched, sampled) = if filtered {
                    session::frames_json_filtered(ds, id.as_deref(), dlc, t_from, t_to)
                } else {
                    let (f, s) = session::frames_json(ds);
                    (f, ds.frames.len(), s)
                };
                json!({
                    "source": desc,
                    "collected": collected,
                    "parsed_ok": parsed_ok,
                    "bad_lines": bad_lines,
                    "gaps_detected": gaps,
                    "stop_reason": stop_label,
                    "stop_detail": stop_text,
                    "epoch_ns": epoch,
                    "channels": session::channels_json(ds),
                    "warnings": warns,
                    "filter": {"id": id, "dlc": dlc, "t_from": t_from, "t_to": t_to},
                    "total_matched": total_matched,
                    "frames_returned": frames.len(),
                    "frames_sampled": sampled,
                    "frames": frames,
                    "session_note": "这批帧已成为当前会话:query_events/export_context/get_signal_series 默认使用它(read_frames 会整体替换会话)",
                })
            })
            .ok_or_else(|| "内部错误:会话读不到".to_string())
    }

    fn do_query_events(&self, p: QueryEventsParams) -> Result<Value, String> {
        // 带数据源参数 → 先收集(替换会话);否则直接分析当前会话
        if let Some(src) = Source::from_parts(p.device.as_deref(), p.tcp.as_deref(), p.file.as_deref()) {
            self.collect_into_session(src, p.max_frames, p.seconds, p.dbc.as_deref(), p.rules.as_deref())?;
        } else if !self.session.has_data() {
            return Err("当前会话为空:先用 read_frames 收集帧,或在本次调用里给 device/tcp/file 参数".into());
        }
        let max_out = p
            .max_events
            .unwrap_or(session::RENDER_MAX_EVENTS)
            .clamp(1, session::RENDER_MAX_EVENTS);
        let kind = p.kind.clone();
        let desc = self.session.source_desc().unwrap_or_default();
        self.session
            .with_analyze(|_s, ds: &Dataset| {
                let (events, total, sampled) = session::events_json(ds, kind.as_deref(), max_out);
                let mut by_kind = std::collections::BTreeMap::<String, usize>::new();
                for e in &ds.events {
                    *by_kind.entry(e.kind.label().to_string()).or_default() += 1;
                }
                json!({
                    "source": desc,
                    "kind_filter": kind,
                    "total_matched": total,
                    "returned": events.len(),
                    "sampled": sampled,
                    "by_kind": by_kind,
                    "events": events,
                    "evidence_note": "events[].frame 是证据帧号 = read_frames 返回的 frames[] 下标(frame_no),可直接引用回跳",
                })
            })
            .ok_or_else(|| "内部错误:会话读不到".to_string())
    }

    /// T11:信号序列查询。给 file 则先收集(可带 dbc/rules);否则用当前会话。
    fn do_get_signal_series(&self, p: GetSignalSeriesParams) -> Result<Value, String> {
        if let Some(file) = &p.file {
            self.collect_into_session(
                Source::File(file.clone()),
                Some(p.max_frames.unwrap_or(100_000)),
                None,
                p.dbc.as_deref(),
                p.rules.as_deref(),
            )?;
        } else if !self.session.has_data() {
            return Err("当前会话为空:先用 read_frames 收集帧,或给 file 参数(可带 dbc)".into());
        }
        let max_pts = p.max_points.unwrap_or(2000).clamp(1, 100_000);
        let desc = self.session.source_desc().unwrap_or_default();
        self.session
            .with_analyze(|_s, ds: &Dataset| {
                let mut v = session::signal_series_json(ds, &p.signal, p.t_from, p.t_to, max_pts);
                v["source"] = json!(desc);
                v["t_from"] = json!(p.t_from);
                v["t_to"] = json!(p.t_to);
                v["hint"] = json!("points[].frame_no 可回跳 read_frames;mux_of 标明多路复用归属(选择器+值)");
                v
            })
            .ok_or_else(|| "内部错误:会话读不到".to_string())
    }

    fn do_export_context(&self, p: ExportContextParams) -> Result<Value, String> {
        if !self.session.has_data() {
            return Err("当前会话为空:先用 read_frames 收集帧再导出".into());
        }
        // 输出路径:参数 > ai-gate.json 所在目录 > 当前目录;文件名带毫秒时间戳防覆盖
        let out_path = match &p.path {
            Some(x) => std::path::PathBuf::from(x),
            None => {
                let base = config::find_config_path()
                    .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                    .or_else(|| std::env::current_dir().ok())
                    .unwrap_or_else(|| std::path::PathBuf::from("."));
                base.join("ai-gate-export")
                    .join(format!("context-{}.json", unix_ms()))
            }
        };
        if let Some(dir) = out_path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("创建目录 {} 失败: {e}", dir.display()))?;
        }
        let (text, frames_written, events_written, sampled) = self
            .session
            .with_analyze(|s, ds: &Dataset| {
                let (mut frames, sampled_frames) = session::frames_json(ds);
                let (events, _total, _s) = session::events_json(ds, None, usize::MAX);
                let mut value = build_context_value(s, ds, &frames, &events, sampled_frames);
                let mut text = serde_json::to_string_pretty(&value).unwrap_or_default();
                // 单文件 ≤10MB(与 core 证据包一致);超限对帧均匀抽稀后重写
                const MAX_BYTES: usize = 10 * 1024 * 1024;
                let mut by_size = false;
                if text.len() > MAX_BYTES {
                    let n = ds.frames.len().min(session::RENDER_MAX_FRAMES);
                    let step = ds.frames.len() as f64 / n as f64;
                    let idx: Vec<usize> = (0..n)
                        .map(|k| ((k as f64 * step) as usize).min(ds.frames.len() - 1))
                        .collect();
                    frames = idx.iter().map(|&i| session::frame_json(ds, i)).collect();
                    value = build_context_value(s, ds, &frames, &events, true);
                    text = serde_json::to_string_pretty(&value).unwrap_or_default();
                    by_size = true;
                }
                (text, frames.len(), events.len(), by_size)
            })
            .ok_or_else(|| "内部错误:会话读不到".to_string())?;
        std::fs::write(&out_path, &text).map_err(|e| format!("写出 {} 失败: {e}", out_path.display()))?;
        Ok(json!({
            "path": out_path.display().to_string(),
            "bytes": text.len(),
            "frames": frames_written,
            "events": events_written,
            "frames_sampled": sampled,
            "note": "单文件 JSON 上下文包:schema/generated_at/source/meta/frames/events;供人工复核或塞给任何 AI 上下文",
        }))
    }
}

/// 组装上下文包 JSON(帧/事件 + 摘要 meta;不含推断性结论,与 core 证据包原则一致)
fn build_context_value(
    s: &session::Session,
    ds: &Dataset,
    frames: &[Value],
    events: &[Value],
    frames_sampled: bool,
) -> Value {
    json!({
        "schema": "iot-probe ai-gate context pack v1",
        "generated_at": unix_ms(),
        "source": s.source_desc,
        "epoch_ns": s.epoch_ns,
        "meta": {
            "frames_total": ds.frames.len(),
            "frames_in_pack": frames.len(),
            "frames_sampled": frames_sampled,
            "events_total": ds.events.len(),
            "records": ds.records.len(),
            "channels": session::channels_json(ds),
            "warnings": s.warnings.iter().take(50).collect::<Vec<_>>(),
        },
        "frames": frames,
        "events": events,
    })
}

/// 当前 Unix 毫秒(文件名/生成时间)
fn unix_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// T11:由 dbc/rules 路径构建分析配置(缺省 default;读失败 → 中文错误)
fn build_cfg(dbc: Option<&str>, rules: Option<&str>) -> Result<AnalyzeCfg, String> {
    let mut cfg = AnalyzeCfg::default();
    if let Some(p) = dbc {
        let (text, _enc) = iotprobe_core::textio::read_text(std::path::Path::new(p))
            .map_err(|e| format!("读 DBC {p} 失败: {e}"))?;
        let parsed = iotprobe_core::dbc::parse(&text);
        if parsed.msgs.is_empty() {
            return Err(format!("DBC {p} 中没有可识别的报文(BO_)"));
        }
        cfg.dbc = Some(parsed);
    }
    if let Some(d) = rules {
        cfg.rule_packs.push(
            iotprobe_core::rules::load_pack_dir(std::path::Path::new(d))
                .map_err(|e| format!("规则包 {d} 加载失败: {e}"))?,
        );
    }
    Ok(cfg)
}

/// 设备名清单(错误信息用)
fn list_names(cfg: &AiGateConfig) -> String {
    if cfg.devices.is_empty() {
        "(空)".into()
    } else {
        cfg.devices.iter().map(|d| d.name.as_str()).collect::<Vec<_>>().join(", ")
    }
}

// ---------- rmcp 宏接线 ----------

#[tool_router(router = tool_router)]
impl AimcpServer {
    /// 列出 ai-gate 配置(ai-gate.json)里的 serbox 设备。
    #[tool(
        name = "list_devices",
        description = "列出 ai-gate 配置(ai-gate.json)里的 serbox 设备清单:devices[{name, tcp}] 与配置文件路径。无配置文件时返回空列表 + hint(如何创建配置,或改用 read_frames 的 tcp 参数直连)。开场第一步,确认现场有哪些设备/通道。",
        annotations(read_only_hint = true)
    )]
    fn list_devices(&self, Parameters(_p): Parameters<ListDevicesParams>) -> Result<CallToolResponse, McpError> {
        match Self::do_list_devices() {
            Ok(v) => text_response(v.to_string()),
            Err(e) => error_response(e),
        }
    }

    /// 收集帧并返回结构化帧列表(ts/通道/方向/hex/解析摘要);结果写入当前会话。
    #[tool(
        name = "read_frames",
        description = "收集总线帧并返回结构化列表:每帧含 frame_no/t_rel/t_wall/channel/dir/proto/hex/summary(协议解析摘要)。数据源三选一:device=ai-gate.json 设备名;tcp=直连地址 host:port(serbox NDJSON 帧流 3333);file=日志文件路径(.ndjson 录制 或 candump/asc/blf/pcap/hexlog 等,自动嗅探)。可选 dbc=DBC 文件路径(解出命名信号进 summary)、rules=规则包目录(评估规则/合成无时间戳日志的时间轴)、max_frames(默认 200,上限 100000)、seconds(TCP 默认 10s)。过滤:id=0x865ff11(按 CAN ID)、dlc=4、t_from/t_to(相对秒)——过滤先于抽稀,少量匹配帧全部返回不被丢掉。不带数据源参数时复用当前会话。收集结果成为当前会话(整体替换);排故先 query_events 看事件,看曲线用 get_signal_series。",
        annotations(read_only_hint = true)
    )]
    fn read_frames(&self, Parameters(p): Parameters<ReadFramesParams>) -> Result<CallToolResponse, McpError> {
        match self.do_read_frames(p) {
            Ok(v) => text_response(v.to_string()),
            Err(e) => error_response(e),
        }
    }

    /// 对帧跑完整分析管线,返回异常事件列表(类型/时间/证据帧号)。
    #[tool(
        name = "query_events",
        description = "对收集到的帧跑 iot-probe 分析管线(协议识别/CRC/请求响应配对/丢帧/间隔),返回事件列表:kind(如 校验错误/请求无响应/流丢段/间隔异常)、time、channel、detail、frame(证据帧号 = read_frames 的 frames 下标 frame_no)。可选 kind 子串过滤(如 \"Timeout\"/\"校验\")、max_events(默认 200)。不带数据源参数时分析当前会话;带 device/tcp/file 参数则先收集再分析(会替换会话)。排故第二步:先看事件再翻帧。",
        annotations(read_only_hint = true)
    )]
    fn query_events(&self, Parameters(p): Parameters<QueryEventsParams>) -> Result<CallToolResponse, McpError> {
        match self.do_query_events(p) {
            Ok(v) => text_response(v.to_string()),
            Err(e) => error_response(e),
        }
    }

    /// T11:查询命名信号的时序序列(值/时间/证据帧号),支持时间窗与多路复用归属。
    #[tool(
        name = "get_signal_series",
        description = "查询命名信号的时序序列:返回 series[{key, unit, points[{t_rel,t_ns,value,frame_no}], mux_of}]。signal=信号名(全等或 ·后缀匹配,如 P44_Active_power_setpoint / RTT·参数设置→应答)。给 file=日志路径(candump/asc 等)+ dbc=DBC 路径则先收集再解出命名信号;否则用当前会话(read_frames 带 dbc 收集后即可查)。可选 t_from/t_to(相对秒)时间窗、max_points(默认 2000,超限抽稀标注)。看某信号随时间变化/越限/多路复用分支时用;frame_no 可回跳 read_frames。",
        annotations(read_only_hint = true)
    )]
    fn get_signal_series(&self, Parameters(p): Parameters<GetSignalSeriesParams>) -> Result<CallToolResponse, McpError> {
        match self.do_get_signal_series(p) {
            Ok(v) => text_response(v.to_string()),
            Err(e) => error_response(e),
        }
    }

    /// 把当前会话(帧+事件)写成单文件 JSON 上下文包,返回路径。
    #[tool(
        name = "export_context",
        description = "把当前收集的帧+事件导出为单文件 JSON 上下文包(schema/generated_at/source/meta/frames/events),返回文件绝对路径。可选 path 指定输出位置(缺省写到 ai-gate.json 所在目录的 ai-gate-export/context-<时间戳>.json)。单文件 ≤10MB,超限自动抽稀帧并标注。供人工复核、跨会话留证或直接塞进其他 AI 上下文。",
        annotations(read_only_hint = true)
    )]
    fn export_context(&self, Parameters(p): Parameters<ExportContextParams>) -> Result<CallToolResponse, McpError> {
        match self.do_export_context(p) {
            Ok(v) => text_response(v.to_string()),
            Err(e) => error_response(e),
        }
    }
}

#[prompt_router]
impl AimcpServer {
    /// serbox-expert:总线专家系统提示词(通道约定/frame.schema/排故打法/输出格式)。
    #[prompt(
        name = "serbox-expert",
        description = "总线专家系统提示词:bus.ch 通道约定(0=485/1=232/2=TTL)、frame.schema 字段含义、排故打法(query_events→read_frames→假设→建议验证)、输出格式约定(结论必须带帧号引用)。调用后按它扮演 serbox 总线专家。"
    )]
    fn serbox_expert(&self) -> GetPromptResult {
        GetPromptResult::new(vec![PromptMessage::new_text(Role::User, SERBOX_EXPERT_PROMPT)])
            .with_description("serbox 总线专家系统提示词(ai-gate 提示词包 v1)")
    }
}

// 工具 + 提示词双路由;get_info 手写(同时声明两个 capability,并带 instructions)
#[tool_handler(router = self.tool_router)]
#[prompt_handler(router = self.prompt_router)]
impl ServerHandler for AimcpServer {
    fn get_info(&self) -> ServerConfig {
        let mut info = InitializeResult::new(
            ServerCapabilities::builder().enable_tools().enable_prompts().build(),
        );
        info.server_info = Implementation::new("iotprobe-ai-gate", env!("CARGO_PKG_VERSION"))
            .with_title("iot-probe ai-gate")
            .with_description("serbox/iot-probe 总线能力的 MCP 代理层(第一版只读)");
        info.instructions = Some(SERVER_INSTRUCTIONS.to_string());
        info
    }
}
