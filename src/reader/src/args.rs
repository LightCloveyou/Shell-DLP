use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

#[derive(Debug)]
pub(crate) struct ReaderOptions {
    pub(crate) file: PathBuf,
    pub(crate) debug: bool,
    pub(crate) tail: usize,
    pub(crate) once: bool,
}

pub(crate) fn parse_arguments(
    arguments: impl IntoIterator<Item = OsString>,
) -> Result<Option<ReaderOptions>, String> {
    let mut file = None;
    let mut debug = false;
    let mut tail = 20;
    let mut once = false;
    let mut positional = false;
    let mut arguments = arguments.into_iter();
    while let Some(arg) = arguments.next() {
        match if positional { None } else { arg.to_str() } {
            Some("--") => positional = true,
            Some("--help" | "-h") => return Ok(None),
            Some("--debug" | "-d") => debug = true,
            Some("--once") => once = true,
            Some("--all") => tail = usize::MAX,
            Some("--tail" | "-n") => {
                tail = arguments
                    .next()
                    .and_then(|n| n.to_str()?.parse::<usize>().ok())
                    .filter(|n| *n > 0)
                    .ok_or("--tail 后面需要一个正整数")?;
            }
            Some("--file") => {
                if file.is_some() {
                    return Err("只接受一个日志文件".into());
                }
                let path = arguments
                    .next()
                    .filter(|p| !p.is_empty() && !p.to_string_lossy().starts_with('-'))
                    .ok_or("--file 缺少路径")?;
                file = Some(PathBuf::from(path));
            }
            Some(s) if s.starts_with('-') => return Err(format!("未知选项：{s}")),
            _ if arg.is_empty() => return Err("日志文件路径不能为空".into()),
            _ if file.is_none() => file = Some(PathBuf::from(arg)),
            _ => return Err("只接受一个日志文件".into()),
        }
    }
    let file = file.unwrap_or_else(|| {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("reader project must be under <project>/src/reader")
            .join("logs")
            .join("events.jsonl")
    });
    Ok(Some(ReaderOptions {
        file,
        debug,
        tail,
        once,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_words(words: &[&str]) -> Result<Option<ReaderOptions>, String> {
        parse_arguments(words.iter().map(OsString::from))
    }

    #[test]
    fn defaults_to_recent_project_log() {
        let args = parse_words(&[]).unwrap().unwrap();
        assert!(args.file.ends_with("logs/events.jsonl"));
        assert_eq!(args.tail, 20);
        assert!(!args.once && !args.debug);
    }

    #[test]
    fn parses_flags_and_last_history_limit() {
        let args = parse_words(&["--all", "-n", "5", "--once", "-d", "--file", "events.jsonl"])
            .unwrap()
            .unwrap();
        assert_eq!(args.file, PathBuf::from("events.jsonl"));
        assert_eq!(args.tail, 5);
        assert!(args.once && args.debug);
        assert_eq!(
            parse_words(&["--tail", "5", "--all"])
                .unwrap()
                .unwrap()
                .tail,
            usize::MAX
        );
    }

    #[test]
    fn terminator_allows_option_shaped_paths() {
        assert_eq!(
            parse_words(&["--", "--debug"]).unwrap().unwrap().file,
            PathBuf::from("--debug")
        );
    }

    #[test]
    fn help_stops_parsing() {
        for help in ["--help", "-h"] {
            assert!(parse_words(&[help, "--unknown"]).unwrap().is_none());
        }
    }

    #[test]
    fn rejects_invalid_counts_and_paths() {
        for words in [
            vec!["--tail"],
            vec!["--tail", "0"],
            vec!["-n", "-1"],
            vec!["--tail", "many"],
            vec!["--file"],
            vec!["--file", ""],
            vec!["--file", "--debug"],
            vec![""],
            vec!["first", "second"],
            vec!["--file", "first", "second"],
            vec!["first", "--file", "second"],
            vec!["--unknown"],
        ] {
            assert!(parse_words(&words).is_err(), "accepted {words:?}");
        }
    }
}
