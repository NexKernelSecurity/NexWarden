// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Minimal glob matching for selectors: `*` matches within a `/`-separated
//! segment, `**` across segments, `?` one character (not `/`). No character classes.

/// Whether `pat` contains glob syntax.
pub fn is_glob(pat: &str) -> bool {
    pat.contains(['*', '?'])
}

/// Whether `text` matches `pat`.
pub fn matches(pat: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pat.chars().collect(), text.chars().collect());
    // Iterative DP over (pattern index, text index); patterns are short.
    let mut memo = vec![vec![None; t.len() + 1]; p.len() + 1];
    go(&p, &t, 0, 0, &mut memo)
}

fn go(p: &[char], t: &[char], i: usize, j: usize, memo: &mut Vec<Vec<Option<bool>>>) -> bool {
    if let Some(v) = memo[i][j] {
        return v;
    }
    let r = match p.get(i) {
        None => j == t.len(),
        Some('*') if p.get(i + 1) == Some(&'*') => (j..=t.len()).any(|k| go(p, t, i + 2, k, memo)),
        Some('*') => (j..=t.len())
            .take_while(|&k| k == j || t[k - 1] != '/')
            .any(|k| go(p, t, i + 1, k, memo)),
        Some('?') => t.get(j).is_some_and(|&c| c != '/') && go(p, t, i + 1, j + 1, memo),
        Some(&c) => t.get(j) == Some(&c) && go(p, t, i + 1, j + 1, memo),
    };
    memo[i][j] = Some(r);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        assert!(matches("/usr/bin/curl", "/usr/bin/curl"));
        assert!(!matches("/usr/bin/curl", "/usr/bin/curl2"));
        assert!(matches("/opt/scada/bin/*", "/opt/scada/bin/modbus-gw"));
        assert!(!matches("/opt/scada/*", "/opt/scada/bin/modbus-gw"));
        assert!(matches("/opt/scada/**", "/opt/scada/bin/modbus-gw"));
        assert!(matches("/usr/bin/python3.??", "/usr/bin/python3.10"));
        assert!(matches("*.service", "plcd.service") && !matches("*.service", "session-3.scope"));
        assert!(matches("registry.local/hmi:*", "registry.local/hmi:2.1"));
        assert!(matches("**", "") && matches("*", ""));
        assert!(is_glob("/opt/*") && !is_glob("/usr/bin/curl"));
    }
}
