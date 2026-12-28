//! Rules out logged messages a regex can't match, so that a body which belongs to thousands of
//! exchanges is unpacked and scanned once, not once per exchange.
//!
//! The filter only ever answers "certainly no match" or "maybe". Why the first answer is safe:
//!
//! 1. It uses a looser regex: every assertion and look-around (`^`, `\b`, `(?=…)`) counts as true
//!    and a back reference matches anything. Wherever the real regex matches, this one does too.
//! 2. The looser regex runs as a DFA over the whole message, head first. All a DFA knows about the
//!    text it has read is its current state, so what the body adds depends only on the body and on
//!    the state the head ended in. That pair is what is remembered. Matches that start in the head
//!    and end in the body are part of it.

use crate::db::DbReader;

use anyhow::Result;
use fancy_regex::Expr;
use regex_automata::{
    hybrid::{
        dfa::{Cache, DFA},
        LazyStateID,
    },
    Input,
};
use std::collections::HashMap;

const MAX_CLEARS: usize = 3;

pub struct RegexFilter {
    dfa: DFA,
    cache: Cache,
    /// (body, state after the head) -> can this message match?
    known: HashMap<(i64, LazyStateID), bool>,
    /// The DFA drops all its states when its memory is full, and `known` is only good until then.
    clears: usize,
}

enum Scan {
    Match,
    /// No match so far; the state to go on with.
    State(LazyStateID),
}

impl RegexFilter {
    /// `None` when there is no useful looser regex: search every message then.
    pub fn new(pattern: &str) -> Option<Self> {
        let mut loose = String::new();
        loosen(Expr::parse_tree(pattern).ok()?.expr).to_str(&mut loose, 0);
        // Some regexes need too many states to be fast this way. Give up on those early.
        let config = DFA::config().minimum_cache_clear_count(Some(MAX_CLEARS));
        let dfa = DFA::builder().configure(config).build(&loose).ok()?;
        let mut filter = Self {
            cache: dfa.create_cache(),
            dfa,
            known: HashMap::new(),
            clears: 0,
        };
        // A regex that matches nothing at all, such as `a*`, matches everywhere
        let matches_empty = filter.scan(None, b"").and_then(|s| filter.finish(s))?;
        (!matches_empty).then_some(filter)
    }

    /// The full message, or `None` when it certainly has no match.
    pub fn candidate(
        &mut self,
        db: &DbReader,
        mut head: Vec<u8>,
        body_id: Option<i64>,
    ) -> Result<Option<Vec<u8>>> {
        // The head of a message with a body ends with a newline, so replacing invalid UTF-8 in
        // both parts gives the same text as doing it in the whole message.
        let after_head = self.scan(None, String::from_utf8_lossy(&head).as_bytes());
        let Some(body_id) = body_id else {
            let maybe = after_head.and_then(|s| self.finish(s)).unwrap_or(true);
            return Ok(maybe.then_some(head));
        };
        if self.cache.clear_count() != self.clears {
            self.clears = self.cache.clear_count();
            self.known.clear();
        }
        let Some(Scan::State(state)) = after_head else {
            head.extend_from_slice(&db.body(body_id)?);
            return Ok(Some(head));
        };
        let key = (body_id, state);
        if self.known.get(&key) == Some(&false) {
            return Ok(None);
        }
        let body = db.body(body_id)?;
        if !self.known.contains_key(&key) {
            let maybe = self
                .scan(Some(state), String::from_utf8_lossy(&body).as_bytes())
                .and_then(|s| self.finish(s))
                .unwrap_or(true);
            if self.cache.clear_count() == self.clears {
                self.known.insert(key, maybe);
            }
            if !maybe {
                return Ok(None);
            }
        }
        head.extend_from_slice(&body);
        Ok(Some(head))
    }

    /// Read `text` from a state, or from the start of a message. `None` when the DFA gave up.
    fn scan(&mut self, from: Option<LazyStateID>, text: &[u8]) -> Option<Scan> {
        let mut state = match from {
            Some(state) => state,
            None => {
                let start = Input::new(b"");
                self.dfa.start_state_forward(&mut self.cache, &start).ok()?
            }
        };
        for byte in text {
            state = self.dfa.next_state(&mut self.cache, state, *byte).ok()?;
            if state.is_match() {
                return Some(Scan::Match);
            }
            if state.is_quit() {
                return None;
            }
        }
        Some(Scan::State(state))
    }

    /// Whether the message matches when it ends here.
    fn finish(&mut self, scan: Scan) -> Option<bool> {
        let Scan::State(state) = scan else {
            return Some(true);
        };
        let end = self.dfa.next_eoi_state(&mut self.cache, state).ok()?;
        (!end.is_quit()).then(|| end.is_match())
    }
}

/// A regex that matches at least wherever `expr` does, using only what a DFA can do.
fn loosen(expr: Expr) -> Expr {
    let all = |list: Vec<Expr>| list.into_iter().map(loosen).collect();
    let nothing = || Expr::Group(Box::new(Expr::Empty));
    match expr {
        Expr::Concat(list) => Expr::Concat(all(list)),
        Expr::Alt(list) => Expr::Alt(all(list)),
        Expr::Group(child) | Expr::AtomicGroup(child) => Expr::Group(Box::new(loosen(*child))),
        Expr::Repeat {
            child,
            lo,
            hi,
            greedy,
        } => Expr::Repeat {
            child: Box::new(loosen(*child)),
            lo,
            hi,
            greedy,
        },
        Expr::Backref(_) => Expr::Repeat {
            child: Box::new(Expr::Any { newline: true }),
            lo: 0,
            hi: usize::MAX,
            greedy: true,
        },
        Expr::Conditional {
            condition,
            true_branch,
            false_branch,
        } => Expr::Alt(vec![
            Expr::Concat(all(vec![*condition, *true_branch])),
            loosen(*false_branch),
        ]),
        Expr::Assertion(_)
        | Expr::LookAround(..)
        | Expr::KeepOut
        | Expr::ContinueFromPreviousMatchEnd
        | Expr::BackrefExistsCondition(_) => nothing(),
        Expr::Empty | Expr::Any { .. } | Expr::Literal { .. } | Expr::Delegate { .. } => expr,
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        query::{Filter, LogDir, SearchOptions},
        store::{IndexEntry, LogFormat, Store},
    };

    struct Random(u64);

    impl Random {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 8) as usize % n
        }

        fn pick<'a, T>(&mut self, from: &'a [T]) -> &'a T {
            &from[self.below(from.len())]
        }

        fn regex(&mut self, depth: usize) -> String {
            const ASSERTIONS: [&str; 9] = [
                "^", "$", "(?m:^)", "(?m:$)", r"\b", r"\B", r"\A", r"\z", r"\K",
            ];
            const ATOMS: [&str; 21] = [
                "a",
                "b",
                "c",
                "ab",
                ":",
                "\"",
                "é",
                ".",
                r"\n",
                r"\r\n",
                r"\s",
                r"\S",
                r"\w",
                r"\W",
                "[^a]",
                "[^\"]",
                "[a-c]",
                "(?s:.)",
                r"\r\n\r\n",
                "\u{fffd}",
                r"(\w)\1",
            ];
            const REPEATS: [&str; 9] = ["", "", "*", "+", "?", "*?", "+?", "{2}", "{1,3}"];
            if depth == 0 {
                if self.below(4) == 0 {
                    return self.pick(&ASSERTIONS).to_string();
                }
                let atom = *self.pick(&ATOMS);
                return format!("(?:{atom}){}", self.pick(&REPEATS));
            }
            let (a, b) = (self.regex(depth - 1), self.regex(depth - 1));
            match self.below(12) {
                0 => format!("(?:{a}|{b})"),
                1 => format!("(?={a}){b}"),
                2 => format!("{a}(?!{b})"),
                3 => format!("(?<=a){b}"),
                4 => format!("(?<!b){b}"),
                5 => format!("(?>{a}){b}"),
                6 => format!("(?:{a}){}", self.pick(&REPEATS)),
                7 => format!("({a})?(?(1){b}|a)"),
                _ => format!("{a}{b}"),
            }
        }
    }

    /// A file log is searched in full, message by message. A SQLite log with the same exchanges
    /// has to give the same answer to any regex and any text.
    #[test]
    fn finds_exactly_what_a_full_search_finds() {
        const PIECES: [&[u8]; 14] = [
            b"a",
            b"b",
            b"c",
            b"ab",
            b"aa",
            b" ",
            b"\n",
            b"\r\n",
            b"\r\n\r\n",
            b"\"",
            b": ",
            "é".as_bytes(),
            b"\xff",
            b"\xc3",
        ];
        let mut random = Random(0x9e37_79b9_7f4a_7c15);
        let dir = std::env::temp_dir().join(format!("proxyfor-regex-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let files = Store::open_as(dir.join("files"), LogFormat::Files).unwrap();
        let sqlite = Store::open_as(dir.join("sqlite"), LogFormat::Sqlite).unwrap();
        let text = |random: &mut Random, max: usize| -> Vec<u8> {
            (0..random.below(max))
                .flat_map(|_| random.pick(&PIECES).to_vec())
                .collect()
        };
        let bodies: Vec<_> = (0..6).map(|_| text(&mut random, 12)).collect();
        for id in 1..=40 {
            let mut message = || {
                let mut head = text(&mut random, 8);
                // now and then a message without a complete head
                if random.below(10) > 0 {
                    head.extend_from_slice(b"\r\n\r\n");
                }
                [head, random.pick(&bodies).clone()].concat()
            };
            let (req, res) = (message(), message());
            let entry = IndexEntry {
                id,
                ..Default::default()
            };
            files.write(&entry, Some(&req), Some(&res)).unwrap();
            sqlite.write(&entry, Some(&req), Some(&res)).unwrap();
        }
        let (files, sqlite) = (LogDir::new(files.dir()), LogDir::new(sqlite.dir()));
        let (mut valid, mut without_match) = (0, 0);
        for n in 0..700 {
            let regex = n % 7 > 0;
            let pattern = if regex {
                let depth = 1 + random.below(2);
                random.regex(depth)
            } else {
                const TEXT: [&str; 9] = ["a", "B", "ab", "é", "\u{fffd}", "\n", "\r\n", ": ", "\""];
                (0..random.below(4)).map(|_| *random.pick(&TEXT)).collect()
            };
            let opts = SearchOptions {
                regex,
                ignore_case: random.below(2) == 0,
                limit: *random.pick(&[3, 100]),
                ..Default::default()
            };
            let Ok(want) = files.search(&pattern, &opts, &Filter::default()) else {
                continue;
            };
            let got = sqlite.search(&pattern, &opts, &Filter::default()).unwrap();
            assert_eq!(got, want, "{pattern}");
            valid += 1;
            without_match += usize::from(want.is_empty());
        }
        assert!(valid > 500 && without_match > 50, "{valid} {without_match}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
