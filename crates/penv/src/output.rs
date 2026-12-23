use std::io::Write;

use serde_json::Value;

use crate::cli::Format;
use crate::env::Env;
use crate::error::{CliError, Exit};

/// What one command produced, in both forms, and what it exits with. The renderer
/// picks the form; only the command knows whether the news is good.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub json: Value,
    pub text: String,
    pub exit: Exit,
    /// The command wrote whatever the caller needs itself.
    pub silent: bool,
    /// The text is a list to read, not news that something was done.
    pub listing: bool,
}

impl Report {
    pub fn new(json: Value, text: impl Into<String>) -> Report {
        Report {
            json,
            text: text.into(),
            exit: Exit::Ok,
            silent: false,
            listing: false,
        }
    }

    pub fn listing(mut self) -> Report {
        self.listing = true;
        self
    }

    pub fn silent() -> Report {
        Report {
            json: Value::Null,
            text: String::new(),
            exit: Exit::Ok,
            silent: true,
            listing: false,
        }
    }

    pub fn with_exit(mut self, exit: Exit) -> Report {
        self.exit = exit;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Render {
    pub json: bool,
    pub color: bool,
}

/// JSON whenever stdout is not a terminal, or the caller asked for it. Colour only
/// on a terminal that has not opted out.
pub fn resolve(
    force_json: bool,
    format: Option<Format>,
    agent: bool,
    stdout_tty: bool,
    env: &Env,
) -> Render {
    let json = match format {
        Some(Format::Json) => true,
        Some(Format::Text) => false,
        None => force_json || agent || !stdout_tty,
    };
    let opted_out = env.get("NO_COLOR").is_some_and(|v| !v.is_empty())
        || env.get("CLICOLOR").is_some_and(|v| v == "0");
    Render {
        json,
        color: stdout_tty && !json && !opted_out,
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Style {
    color: bool,
}

impl Style {
    fn paint(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\u{1b}[{code}m{text}\u{1b}[0m")
        } else {
            text.to_string()
        }
    }

    pub fn bold(&self, text: &str) -> String {
        self.paint("1", text)
    }

    pub fn dim(&self, text: &str) -> String {
        self.paint("2", text)
    }

    pub fn red(&self, text: &str) -> String {
        self.paint("31", text)
    }

    pub fn green(&self, text: &str) -> String {
        self.paint("32", text)
    }

    pub fn yellow(&self, text: &str) -> String {
        self.paint("33", text)
    }
}

pub struct Output {
    render: Render,
}

impl Output {
    pub fn new(render: Render) -> Output {
        Output { render }
    }

    pub fn is_json(&self) -> bool {
        self.render.json
    }

    pub fn style(&self) -> Style {
        Style {
            color: self.render.color,
        }
    }

    pub fn write(&self, report: &Report, to: &mut impl Write) -> std::io::Result<()> {
        if report.silent {
            Ok(())
        } else if self.render.json {
            writeln!(to, "{}", serde_json::to_string_pretty(&report.json)?)
        } else if report.text.is_empty() {
            Ok(())
        } else {
            let text = report.text.trim_end();
            // Anything but a clean exit is a list of problems to read.
            let drawn = if report.listing || report.exit != Exit::Ok {
                crate::ui::listing(text)
            } else {
                crate::ui::done(text)
            };
            if drawn {
                Ok(())
            } else {
                writeln!(to, "{text}")
            }
        }
    }

    pub fn fail(&self, error: &CliError, to: &mut impl Write) -> std::io::Result<()> {
        if !self.render.json && crate::ui::fail(error) {
            return Ok(());
        }
        writeln!(to, "{}", self.refusal(error))
    }

    /// A refusal as text, for where nothing can be drawn.
    pub fn refusal(&self, error: &CliError) -> String {
        if self.render.json {
            return error.to_json().to_string();
        }
        let style = self.style();
        format!(
            "{} {} {}",
            style.red("error:"),
            error.message,
            style.dim(&error.fix)
        )
    }
}

/// Left-aligned columns, two spaces apart. Empty rows render as nothing.
pub fn table(headers: &[&str], rows: &[Vec<String>], style: &Style) -> String {
    if rows.is_empty() {
        return String::new();
    }
    if crate::ui::pretty() {
        return crate::ui::table(headers, rows);
    }
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i < widths.len() {
                widths[i] = widths[i].max(cell.chars().count());
            }
        }
    }
    let mut out = String::new();
    out.push_str(&style.dim(&join(
        &headers.iter().map(|h| h.to_string()).collect::<Vec<_>>(),
        &widths,
    )));
    for row in rows {
        out.push('\n');
        out.push_str(&join(row, &widths));
    }
    out
}

fn join(cells: &[String], widths: &[usize]) -> String {
    let last = cells.len().saturating_sub(1);
    cells
        .iter()
        .enumerate()
        .map(|(i, cell)| {
            if i == last {
                cell.clone()
            } else {
                let pad = widths[i].saturating_sub(cell.chars().count());
                format!("{cell}{}", " ".repeat(pad))
            }
        })
        .collect::<Vec<_>>()
        .join("  ")
}
