use std::ops::Range;

use toml::Spanned;
use toml::de::{DeTable, DeValue};

use crate::diagnostic::{Diagnostic, Position};
use crate::pointer::Pointer;
use crate::template::Template;

pub type Node<'a> = Spanned<DeValue<'a>>;

/// Reads a TOML file field by field, so every complaint has a line.
pub struct Reader<'a> {
    pub file: &'a str,
    pub text: &'a str,
    pub found: Vec<Diagnostic>,
}

impl<'a> Reader<'a> {
    pub fn new(file: &'a str, text: &'a str) -> Reader<'a> {
        Reader {
            file,
            text,
            found: Vec::new(),
        }
    }

    pub fn root(&mut self) -> Option<DeTable<'a>> {
        match DeTable::parse(self.text) {
            Ok(table) => Some(table.into_inner()),
            Err(error) => {
                let at = error.span().map_or(Position::START, |s| self.at(&s));
                // The parser's own message can quote the file; its first line does not.
                let why = error.message().lines().next().unwrap_or("not TOML");
                self.found.push(Diagnostic::new(
                    self.file,
                    at,
                    "toml_invalid",
                    format!("This is not valid TOML: {why}."),
                    "Fix the syntax on this line.",
                ));
                None
            }
        }
    }

    pub fn at(&self, span: &Range<usize>) -> Position {
        Position::of(self.text, span.start)
    }

    pub fn report(
        &mut self,
        at: Position,
        code: &'static str,
        message: impl Into<String>,
        fix: impl Into<String>,
    ) {
        self.found
            .push(Diagnostic::new(self.file, at, code, message, fix));
    }

    pub fn invalid(&mut self, node: &Node, message: impl Into<String>, fix: impl Into<String>) {
        let at = self.at(&node.span());
        self.report(at, "field_invalid", message, fix);
    }

    pub fn known(&mut self, table: &DeTable, place: &str, fields: &[&str]) {
        for key in table.keys() {
            if !fields.contains(&key.get_ref().as_ref()) {
                let at = self.at(&key.span());
                self.report(
                    at,
                    "unknown_field",
                    format!("{} is not a field of {place}.", key.get_ref()),
                    format!("Use one of: {}.", fields.join(", ")),
                );
            }
        }
    }

    pub fn table<'n>(&mut self, node: &'n Node<'a>, what: &str) -> Option<&'n DeTable<'a>> {
        let table = node.get_ref().as_table();
        if table.is_none() {
            self.invalid(node, format!("{what} is not a table."), "Write a table.");
        }
        table
    }

    pub fn string(&mut self, node: &Node, what: &str) -> Option<String> {
        match node.get_ref().as_str() {
            Some(text) if !text.is_empty() => Some(text.to_string()),
            _ => {
                self.invalid(
                    node,
                    format!("{what} is not a non-empty string."),
                    "Write a quoted string.",
                );
                None
            }
        }
    }

    pub fn strings(&mut self, node: &Node, what: &str) -> Vec<String> {
        let list = node.get_ref().as_array().map(|items| {
            items
                .iter()
                .map(|item| item.get_ref().as_str().map(str::to_string))
                .collect::<Option<Vec<_>>>()
        });
        list.flatten().unwrap_or_else(|| {
            self.invalid(
                node,
                format!("{what} is not a list of strings."),
                "Write [\"A\", \"B\"].",
            );
            Vec::new()
        })
    }

    /// A required string; its absence is reported at `place`.
    pub fn required(
        &mut self,
        table: &DeTable,
        name: &str,
        place: Position,
        fix: &str,
    ) -> Option<String> {
        match table.get(name) {
            Some(node) => self.string(node, name),
            None => {
                self.missing(place, name, fix);
                None
            }
        }
    }

    pub fn missing(&mut self, place: Position, name: &str, fix: &str) {
        self.report(place, "field_missing", format!("{name} is missing."), fix);
    }

    pub fn template(&mut self, node: &Node, what: &str) -> Option<Template> {
        let text = self.string(node, what)?;
        match Template::parse(&text) {
            Ok(template) => Some(template),
            Err(why) => {
                self.invalid(
                    node,
                    format!("{what}: {why}."),
                    "Write {{ name }}, with nothing but a name inside.",
                );
                None
            }
        }
    }

    pub fn pointer(&mut self, node: &Node, what: &str) -> Option<Pointer> {
        let text = self.string(node, what)?;
        match Pointer::parse(&text) {
            Ok(pointer) => Some(pointer),
            Err(why) => {
                self.invalid(
                    node,
                    format!("{what}: {why}."),
                    "Write a pointer such as /secrets/*.",
                );
                None
            }
        }
    }
}
