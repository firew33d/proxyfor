//! Which hosts get logged. Traffic to every host is still proxied; scope only decides logging.
//!
//! Scope file format, one pattern per line:
//!
//! ```text
//! # comments and blank lines are ignored
//! example.com          exact host
//! *.example.com        any subdomain (not example.com itself)
//! !cdn.example.com     exclusion, wins over every include
//! ```

use anyhow::{Context, Result};
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct Scope {
    includes: Vec<String>,
    excludes: Vec<String>,
    /// No scope file: log everything.
    all: bool,
}

impl Scope {
    pub fn all() -> Self {
        Self {
            all: true,
            ..Default::default()
        }
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read scope file '{}'", path.display()))?;
        Ok(Self::parse(&text))
    }

    pub fn parse(text: &str) -> Self {
        let mut scope = Self::default();
        for line in text.lines() {
            let line = line
                .split('#')
                .next()
                .unwrap_or_default()
                .trim()
                .to_lowercase();
            if line.is_empty() {
                continue;
            }
            match line.strip_prefix('!') {
                Some(v) => scope.excludes.push(v.trim().to_string()),
                None => scope.includes.push(line),
            }
        }
        scope
    }

    pub fn is_in_scope(&self, host: &str) -> bool {
        if self.all {
            return true;
        }
        let host = host.trim_end_matches('.').to_lowercase();
        if self.excludes.iter().any(|p| host_matches(p, &host)) {
            return false;
        }
        self.includes.iter().any(|p| host_matches(p, &host))
    }
}

/// Glob match on a host: `*` matches any run of characters, including dots.
pub fn host_matches(pattern: &str, host: &str) -> bool {
    glob_match(pattern.as_bytes(), host.as_bytes())
}

fn glob_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while t < text.len() {
        if p < pattern.len() && pattern[p] == b'*' {
            star = Some(p);
            mark = t;
            p += 1;
        } else if p < pattern.len() && pattern[p] == text[t] {
            p += 1;
            t += 1;
        } else if let Some(s) = star {
            p = s + 1;
            mark += 1;
            t = mark;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_rules() {
        let scope = Scope::parse("# acme\nacme.com\n*.acme.com\n!cdn.acme.com\n");
        assert!(scope.is_in_scope("acme.com"));
        assert!(scope.is_in_scope("API.acme.com"));
        assert!(scope.is_in_scope("a.b.acme.com"));
        assert!(!scope.is_in_scope("cdn.acme.com"));
        assert!(!scope.is_in_scope("notacme.com"));
        assert!(!scope.is_in_scope("google.com"));
        assert!(Scope::all().is_in_scope("google.com"));
        assert!(!Scope::parse("").is_in_scope("acme.com"));
    }
}
