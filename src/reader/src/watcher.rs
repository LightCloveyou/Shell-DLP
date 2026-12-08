use crate::{
    args::ReaderOptions,
    journal::JournalCursor,
    presentation::{write_detailed_event, write_summary},
};
use std::{
    fs::{self, File, Metadata},
    io::{self, Read, Write},
    thread,
    time::{Duration, SystemTime},
};

const MAX_READ: u64 = 8 * 1024 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(200);

#[derive(Clone, Copy, Eq, PartialEq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
    created: Option<SystemTime>,
}

impl From<Metadata> for FileStamp {
    fn from(m: Metadata) -> Self {
        Self {
            len: m.len(),
            modified: m.modified().ok(),
            created: m.created().ok(),
        }
    }
}

pub(crate) fn read_log(options: ReaderOptions) -> Result<(), String> {
    let read_error = |e| format!("读取 {} 失败：{e}", options.file.display());
    let mut last = None;
    let mut first = true;
    let mut journal = JournalCursor::default();
    let mut printed = 0usize;
    let mut out = io::BufWriter::new(io::stdout().lock());
    if !options.once {
        eprintln!("正在跟踪 {}；按 Ctrl+C 退出。", options.file.display());
    }
    loop {
        let before = match fs::metadata(&options.file) {
            Ok(m) => FileStamp::from(m),
            Err(e) if !options.once && e.kind() == io::ErrorKind::NotFound => {
                // Starting before the first event (or during a log recreation)
                // is normal. Keep the same deduplication state while waiting.
                first = false;
                last = None;
                thread::sleep(POLL_INTERVAL);
                continue;
            }
            Err(e) => return Err(read_error(e)),
        };
        if last != Some(before) || before.modified.is_none() {
            let file = match File::open(&options.file) {
                Ok(f) => f,
                Err(e) if !options.once && e.kind() == io::ErrorKind::NotFound => {
                    last = None;
                    thread::sleep(POLL_INTERVAL);
                    continue;
                }
                Err(e) => return Err(read_error(e)),
            };
            let mut data = Vec::new();
            file.take(MAX_READ + 1)
                .read_to_end(&mut data)
                .map_err(read_error)?;
            if data.len() as u64 > MAX_READ {
                return Err("日志超过读取上限 8 MiB".into());
            }
            let limit = if first { options.tail } else { usize::MAX };
            let (events, malformed) = journal.consume_snapshot(&data, limit);
            if options.debug && malformed != 0 {
                eprintln!("跳过 {malformed} 条不完整或未知格式的记录。");
            }
            if options.once && events.is_empty() {
                if malformed != 0 {
                    return Err("文件中没有可解析的 Guard 日志记录".into());
                }
                writeln!(out, "还没有扫描记录。").map_err(|e| e.to_string())?;
            }
            let mut write_batch = || -> io::Result<()> {
                for event in &events {
                    if printed != 0 {
                        writeln!(out)?;
                    }
                    printed += 1;
                    writeln!(out, "扫描记录 {printed}")?;
                    if options.debug {
                        write_detailed_event(&mut out, event)?;
                    } else {
                        write_summary(&mut out, event)?;
                    }
                }
                out.flush()
            };
            if let Err(err) = write_batch() {
                return if err.kind() == io::ErrorKind::BrokenPipe {
                    Ok(())
                } else {
                    Err(err.to_string())
                };
            }
            // If a writer was active during this read, revisit the file on the
            // next poll even if it already contains some complete new records.
            let after = fs::metadata(&options.file).ok().map(FileStamp::from);
            last = after.filter(|stamp| *stamp == before);
            first = false;
        }
        if options.once {
            return Ok(());
        }
        thread::sleep(POLL_INTERVAL);
    }
}
