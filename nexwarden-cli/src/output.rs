// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Output: human tables by default, `--json` / `--yaml` for automation, colour only
//! on a terminal (and never with `NO_COLOR`).

use std::io::{IsTerminal as _, Write};

use serde::Serialize;

/// Output format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// Tables and sentences.
    Human,
    /// JSON (JSON Lines for streams).
    Json,
    /// YAML (one document per record for streams).
    Yaml,
}

/// Text styles.
#[derive(Clone, Copy, Debug)]
pub enum Style {
    /// Bold.
    Bold,
    /// Red.
    Red,
    /// Green.
    Green,
    /// Yellow.
    Yellow,
}

/// Whether to colour: human output to a terminal, `NO_COLOR` unset.
pub fn color_enabled(format: Format) -> bool {
    format == Format::Human
        && std::io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none()
}

/// Where and how to print.
pub struct Out<'a> {
    /// Destination.
    pub w: &'a mut dyn Write,
    /// Format.
    pub format: Format,
    /// Use ANSI colours.
    pub color: bool,
}

impl Out<'_> {
    /// `s` in `style` (unchanged without colour).
    pub fn paint(&self, s: &str, style: Style) -> String {
        if !self.color {
            return s.to_owned();
        }
        let code = match style {
            Style::Bold => "1",
            Style::Red => "31",
            Style::Green => "32",
            Style::Yellow => "33",
        };
        format!("\x1b[{code}m{s}\x1b[0m")
    }

    /// Prints `v` as JSON or YAML and returns true; in human format returns false
    /// (the caller prints its own rendering).
    pub fn structured<T: Serialize>(&mut self, v: &T) -> anyhow::Result<bool> {
        match self.format {
            Format::Human => Ok(false),
            Format::Json => {
                writeln!(self.w, "{}", serde_json::to_string_pretty(v)?)?;
                Ok(true)
            }
            Format::Yaml => {
                write!(self.w, "{}", serde_yaml_ng::to_string(v)?)?;
                Ok(true)
            }
        }
    }

    /// One record of a stream: a JSON line or a YAML document. False in human format.
    pub fn record<T: Serialize>(&mut self, v: &T) -> anyhow::Result<bool> {
        match self.format {
            Format::Human => Ok(false),
            Format::Json => {
                writeln!(self.w, "{}", serde_json::to_string(v)?)?;
                Ok(true)
            }
            Format::Yaml => {
                write!(self.w, "---\n{}", serde_yaml_ng::to_string(v)?)?;
                Ok(true)
            }
        }
    }

    /// A table with a bold header; `style` may colour a cell (column, text).
    pub fn table(
        &mut self,
        headers: &[&str],
        rows: &[Vec<String>],
        style: impl Fn(usize, &str) -> Option<Style>,
    ) -> std::io::Result<()> {
        let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
        for r in rows {
            for (i, c) in r.iter().enumerate() {
                if let Some(w) = widths.get_mut(i) {
                    *w = (*w).max(c.chars().count());
                }
            }
        }
        let last = headers.len().saturating_sub(1);
        let line = |cells: Vec<(String, usize)>| -> String {
            let mut s = String::new();
            for (i, (text, plain)) in cells.into_iter().enumerate() {
                s.push_str(&text);
                if i < last {
                    s.push_str(&" ".repeat(widths[i].saturating_sub(plain) + 2));
                }
            }
            s.trim_end().to_owned()
        };
        let head = headers
            .iter()
            .map(|h| (self.paint(h, Style::Bold), h.chars().count()))
            .collect();
        writeln!(self.w, "{}", line(head))?;
        for r in rows {
            let cells = r
                .iter()
                .enumerate()
                .map(|(i, c)| {
                    let n = c.chars().count();
                    (
                        style(i, c).map_or_else(|| c.clone(), |st| self.paint(c, st)),
                        n,
                    )
                })
                .collect();
            writeln!(self.w, "{}", line(cells))?;
        }
        Ok(())
    }
}

/// RFC 3339 time of a Unix ms value, "-" for 0.
pub fn time(ms: u64) -> String {
    if ms == 0 {
        "-".into()
    } else {
        nexwarden_policy::generate::rfc3339(ms)
    }
}

/// "3d 4h 5m 6s", leading zero units left out.
pub fn duration(secs: u64) -> String {
    let parts = [
        (secs / 86_400, "d"),
        (secs / 3600 % 24, "h"),
        (secs / 60 % 60, "m"),
        (secs % 60, "s"),
    ];
    let s: Vec<String> = parts
        .iter()
        .skip_while(|(v, u)| *v == 0 && *u != "s")
        .map(|(v, u)| format!("{v}{u}"))
        .collect();
    s.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_align_and_colour_does_not_shift_columns() {
        let mut buf = Vec::new();
        let mut o = Out {
            w: &mut buf,
            format: Format::Human,
            color: true,
        };
        o.table(&["A", "BB"], &[vec!["long".into(), "x".into()]], |i, _| {
            (i == 0).then_some(Style::Red)
        })
        .unwrap();
        let s = String::from_utf8(buf).unwrap();
        assert_eq!(
            s,
            "\x1b[1mA\x1b[0m     \x1b[1mBB\x1b[0m\n\x1b[31mlong\x1b[0m  x\n"
        );
        assert_eq!(duration(0), "0s");
        assert_eq!(duration(90_061), "1d 1h 1m 1s");
        assert_eq!(duration(3600), "1h 0m 0s");
    }
}
