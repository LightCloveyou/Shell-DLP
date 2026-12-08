mod args;
mod journal;
mod presentation;
mod watcher;

use std::{env, process::ExitCode};

fn main() -> ExitCode {
    let result = match args::parse_arguments(env::args_os().skip(1)) {
        Ok(Some(options)) => watcher::read_log(options),
        Ok(None) => {
            println!("guard-log [--tail 数量 | --all] [--debug] [--once] [--file 日志路径 | [--] 日志路径]\n默认先显示最近 20 条，然后持续输出新增记录；Ctrl+C 退出。\n--debug 展开详细字段；--once 只读取一次。");
            Ok(())
        }
        Err(e) => Err(e),
    };
    if let Err(e) = result {
        eprintln!("guard-log: {e}");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
