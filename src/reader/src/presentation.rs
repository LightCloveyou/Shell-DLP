use serde_json::Value;
use std::io::{self, Write};

fn escape_control_characters(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ if c.is_control()
                || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{2028}' | '\u{2029}') =>
            {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{{{:04X}}}", c as u32);
            }
            _ => out.push(c),
        }
    }
    out
}

fn format_scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.trim().is_empty() => Some(escape_control_characters(s)),
        Value::Bool(b) => Some(if *b { "是" } else { "否" }.to_owned()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn write_field(out: &mut impl Write, name: &str, v: &Value) -> io::Result<()> {
    if let Some(s) = format_scalar(v) {
        writeln!(out, "{name}: {s}")?;
    }
    Ok(())
}

fn field_label(key: &str) -> &str {
    match key {
        "schema" => "日志版本",
        "timestamp" => "时间 UTC",
        "decision" => "判定",
        "severity" => "级别",
        "message" => "提示",
        "reason" => "原因",
        "result" => "AMSI 返回码",
        "dropped" => "丢失记录",
        "process" => "进程",
        "pid" => "PID",
        "tid" => "线程 ID",
        "ppid" => "父 PID",
        "image" => "映像",
        "commandLine" => "启动命令行",
        "cwd" => "工作目录",
        "windowsSession" => "Windows 会话",
        "userSid" => "用户 SID",
        "userName" => "用户名",
        "elevated" => "已提升",
        "integrity" => "完整性级别 RID",
        "architecture" => "进程架构",
        "nativeArchitecture" => "系统架构",
        "created" => "进程创建时间",
        "parentCreated" => "父进程创建时间",
        "parentImage" => "父进程映像",
        "parentCommandLine" => "父进程启动命令行",
        "amsi" => "AMSI",
        "appName" => "应用",
        "contentName" => "来源",
        "content" => "脚本源码",
        "appNameState" => "应用名状态",
        "contentNameState" => "来源名状态",
        "contentSize" => "内容字节数",
        "contentInput" => "读取方式",
        "session" => "会话 ID",
        "sessionPresent" => "会话存在",
        "scanSequence" => "扫描序号",
        "redirectChainSize" => "重定向链大小",
        "allSize" => "整体缓冲区大小",
        "redirectChainAddressPresent" => "重定向链地址存在",
        "allAddressPresent" => "整体缓冲区地址存在",
        "quiet" => "静默标记",
        "ast" => "AST",
        "status" => "解析状态",
        "truncated" => "已截断",
        "commands" => "命令",
        "filePaths" => "文件路径",
        "urls" => "URL",
        "ipAddresses" => "IP",
        "domains" => "域名",
        "pipelines" => "管道",
        "variables" => "变量",
        "stringLiterals" => "字符串",
        "expandableStrings" => "可展开字符串",
        "dynamicExecution" => "动态执行",
        "externalCommands" => "外部命令",
        "encodingCalls" => "编码调用",
        "parseErrors" => "解析错误",
        "dataFlow" => "变量数据流",
        "runspaceId" => "Runspace ID",
        "runspaceState" => "Runspace 状态",
        "availability" => "Runspace 可用性",
        "postUpdate" => "执行后更新",
        "cacheHits" => "状态表命中数",
        "cacheRevalidations" => "缓存核对次数",
        "policy" => "规则",
        "evidence" => "判定依据",
        "previousPolicyUpdates" => "状态确认",
        "ruleId" => "规则 ID",
        "endpoint" => "发送目标",
        "route" => "传播路径",
        "flow" => "数据流",
        "runtimeReads" => "运行时查询次数",
        "variableReads" => "变量读取",
        "environmentReads" => "环境变量读取",
        "commandDefinitions" => "会话命令定义",
        "previousUpdates" => "前序赋值结果",
        "assignments" => "赋值",
        "candidateOrigin" => "可能来源",
        "dependsOn" => "依赖",
        "valueSource" => "值来源",
        "valueType" => "值类型",
        "valueLength" => "值长度",
        "known" | "valueKnown" => "值已知",
        "sensitive" => "敏感标记",
        "persistent" => "跨块继承",
        "prediction" => "静态推断",
        "observed" => "实测结果",
        "updated" => "值已变化",
        "predictionMatches" => "与推断一致",
        "parameters" => "参数",
        "name" => "名称",
        "invocationOperator" => "调用符",
        "line" => "行号",
        "literal" => "字面值",
        "id" => "编号",
        _ => key,
    }
}

fn write_detailed_fields(out: &mut impl Write, path: &str, v: &Value) -> io::Result<()> {
    match v {
        Value::Object(m) => {
            for (key, value) in m {
                let part = escape_control_characters(field_label(key));
                let child = if path.is_empty() {
                    part
                } else {
                    format!("{path} / {part}")
                };
                write_detailed_fields(out, &child, value)?;
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                write_detailed_fields(out, &format!("{path}[{}]", index + 1), item)?;
            }
        }
        _ => write_field(out, path, v)?,
    }
    Ok(())
}

fn format_scalar_list(v: &Value) -> String {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(format_scalar)
        .collect::<Vec<_>>()
        .join("、")
}

pub(crate) fn write_summary(out: &mut impl Write, v: &Value) -> io::Result<()> {
    for key in [
        "timestamp",
        "decision",
        "severity",
        "message",
        "reason",
        "dropped",
    ] {
        if key == "decision" {
            let translated = match v[key].as_str() {
                Some("Block") => Some("已阻断"),
                Some("NotDetected") => Some("本规则未阻断"),
                other => other,
            };
            if let Some(s) = translated {
                writeln!(out, "判定: {}", escape_control_characters(s))?;
            }
        } else if key == "severity" && v[key] == "Information" {
            continue;
        } else {
            let value = if key == "reason" {
                v["ast"]["policy"]["decision"]
                    .as_str()
                    .filter(|s| *s != "uncovered:command-shape")
                    .map(|_| &v["ast"]["policy"]["decision"])
                    .unwrap_or(&v[key])
            } else {
                &v[key]
            };
            write_field(out, field_label(key), value)?;
        }
    }
    write_field(out, "进程 PID", &v["process"]["pid"])?;
    write_field(out, "来源", &v["amsi"]["contentName"])?;
    write_field(out, "内容字节数", &v["amsi"]["contentSize"])?;
    write_field(out, "扫描序号", &v["amsi"]["scanSequence"])?;
    let ast = &v["ast"];
    if let Some(evidence) = ast["policy"]["evidence"].as_array() {
        for item in evidence {
            write_field(out, "发送目标", &item["endpoint"])?;
            if let Some(flow) = item["flow"].as_array() {
                for step in flow {
                    write_field(out, "规则 ID", &step["ruleId"])?;
                    write_field(out, "传播路径", &step["route"])?;
                }
            }
        }
    }
    if ast["status"] != "parsed" {
        write_field(out, "AST 状态", &ast["status"])?;
    }
    let commands = ast["commands"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| format_scalar(&c["name"]))
        .collect::<Vec<_>>()
        .join("、");
    if !commands.is_empty() {
        writeln!(out, "命令: {commands}")?;
    }
    for key in ["urls", "ipAddresses", "domains", "filePaths"] {
        let values = format_scalar_list(&ast[key]);
        if !values.is_empty() {
            writeln!(out, "{}: {values}", field_label(key))?;
        }
    }
    Ok(())
}

pub(crate) fn write_detailed_event(out: &mut impl Write, event: &Value) -> io::Result<()> {
    write_detailed_fields(out, "", event)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn renders_without_empty_fields_or_inline_objects() {
        let event = serde_json::json!({
            "decision":"NotDetected","severity":"Warning","message":"Information missing",
            "process":{"pid":25,"elevated":false,"commandLine":""},
            "amsi":{"scanSequence":1,"content":"first\nsecond"},
            "ast":{"status":"parsed","commands":[{"name":"Invoke-RestMethod","parameters":[{"name":"Body","literal":null}]}],"urls":[]}
        });
        for debug in [false, true] {
            let mut out = Vec::new();
            if debug {
                write_detailed_event(&mut out, &event).unwrap();
            } else {
                write_summary(&mut out, &event).unwrap();
            }
            let show = String::from_utf8(out).unwrap();
            assert!(show.contains("Information missing"));
            assert!(show.lines().all(|line| line.contains(": ")));
            assert!(!show.contains('{') && !show.contains("null"));
            assert!(!show.contains("启动命令行") && !show.contains("字面值"));
            assert_eq!(show.contains("first\\nsecond"), debug);
            if debug {
                assert!(show.contains("已提升: 否"));
            }
        }
    }
}
