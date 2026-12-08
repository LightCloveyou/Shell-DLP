use serde_json::Value;
use std::{
    collections::{hash_map::RandomState, HashSet, VecDeque},
    hash::BuildHasher,
};

// Enough for a whole bounded journal plus a recent generation after retention.
const MAX_REMEMBERED_RECORDS: usize = 256 * 1024;

#[derive(Default)]
pub(crate) struct JournalCursor {
    hasher: RandomState,
    seen: HashSet<u64>,
    recent: VecDeque<u64>,
}

impl JournalCursor {
    pub(crate) fn consume_snapshot(
        &mut self,
        data: &[u8],
        limit: usize,
    ) -> (VecDeque<Value>, usize) {
        let mut events = VecDeque::new();
        let mut malformed = 0;
        // Only newline-terminated records are committed. Leave a partial last
        // line for the next snapshot rather than treating it as malformed.
        let end = data.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
        for line in data[..end].split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.iter().all(|byte| byte.is_ascii_whitespace()) {
                continue;
            }
            // Retention rewrites the same file and preserves records byte for
            // byte. Remember those records independently of their byte offsets.
            let id = self.hasher.hash_one(line);
            if !self.seen.insert(id) {
                continue;
            }
            self.recent.push_back(id);
            if self.recent.len() > MAX_REMEMBERED_RECORDS {
                if let Some(old) = self.recent.pop_front() {
                    self.seen.remove(&old);
                }
            }
            match serde_json::from_slice::<Value>(line) {
                Ok(event)
                    if event["schema"].as_u64() == Some(1) && event["process"].is_object() =>
                {
                    if events.len() == limit {
                        events.pop_front();
                    }
                    events.push_back(event);
                }
                _ => malformed += 1,
            }
        }
        (events, malformed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn history_limit_does_not_replay_older_records_on_append() {
        let mut journal = JournalCursor::default();
        let first = b"{\"schema\":1,\"process\":{},\"amsi\":{\"scanSequence\":1}}\n\
                      {\"schema\":1,\"process\":{},\"amsi\":{\"scanSequence\":2}}\n";
        let (initial, _) = journal.consume_snapshot(first, 1);
        assert_eq!(initial.len(), 1);
        assert_eq!(initial[0]["amsi"]["scanSequence"], 2);
        let mut next = first.to_vec();
        next.extend_from_slice(b"{\"schema\":1,\"process\":{},\"amsi\":{\"scanSequence\":3}}\n");
        let (appended, _) = journal.consume_snapshot(&next, usize::MAX);
        assert_eq!(appended.len(), 1);
        assert_eq!(appended[0]["amsi"]["scanSequence"], 3);
    }
}
