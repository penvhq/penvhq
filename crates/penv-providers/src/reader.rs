use std::ops::Range;

use toml::Spanned;
use toml::de::{DeTable, DeValue};

use crate::diagnostic::{Diagnostic, Position};
use crate::pointer::Pointer;
use crate::template::{Part, Template};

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

    /// One table, or each of a non-empty list of them. The bool: written as a list.
    pub fn tables<'n>(&mut self, node: &'n Node<'a>, what: &str) -> (Vec<&'n DeTable<'a>>, bool) {
        let Some(items) = node.get_ref().as_array() else {
            return (self.table(node, what).into_iter().collect(), false);
        };
        if items.is_empty() {
            self.invalid(
                node,
                format!("{what} is an empty list."),
                format!("Write one table in it, or remove {what}."),
            );
        }
        let items = items.iter().filter_map(|item| self.table(item, what));
        (items.collect(), true)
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

    /// A long literal is refused without being shown: it may be a credential.
    pub fn literal(&mut self, node: &Node, what: &str, text: &str) {
        let Some(word) = dense(text) else { return };
        let written = self.text.get(node.span()).unwrap_or_default();
        let offset = node.span().start + written.find(word).unwrap_or_default();
        self.report(
            Position::of(self.text, offset),
            "fixture_literal_value",
            format!("{what} holds a long literal, and it could be a credential."),
            "Write a placeholder, or a short made-up id such as item-1. Revoke it if it was real.",
        );
    }

    pub fn template(&mut self, node: &Node, what: &str) -> Option<Template> {
        let text = self.string(node, what)?;
        match Template::parse(&text) {
            Ok(template) => {
                for part in template.parts() {
                    if let Part::Text(text) = part {
                        self.literal(node, what, text);
                    }
                }
                Some(template)
            }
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

/// The word a folder and a `Name` share: `aws-sm`, `workers`.
pub fn is_word(word: &str) -> bool {
    (1..=32).contains(&word.len())
        && word.starts_with(|c: char| c.is_ascii_lowercase())
        && word
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// A word with 16 characters or more in pieces that mix letters and digits, as
/// tokens, hashes and UUIDs do and names, paths and dates do not.
fn dense(text: &str) -> Option<&str> {
    let mixed = |piece: &&str| {
        piece.bytes().any(|b| b.is_ascii_digit()) && piece.bytes().any(|b| b.is_ascii_alphabetic())
    };
    text.split(|c: char| !(c.is_ascii_alphanumeric() || "-_.+/=".contains(c)))
        .find(|word| {
            let pieces = word.split(|c: char| !c.is_ascii_alphanumeric());
            pieces.filter(mixed).map(str::len).sum::<usize>() >= 16
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_dense_and_a_name_or_a_date_is_not() {
        for text in [
            "dp.pt.REALLOOKING0123456789",
            "Bearer ghp_a1B2c3D4e5F6g7H8i9J0",
            "3c90c3cc-0d44-4b50-8888-8dd25736052a",
        ] {
            assert!(dense(text).is_some(), "{text}");
        }
        for text in [
            "2018-03-22T02:24:06.945319214Z",
            "arn:aws:secretsmanager:us-west-2:123456789012:secret:x-a1b2c3",
            "GET /v1/projects/my-project-1/secrets/DATABASE_URL/versions/2:access",
            "1.700591229801E9",
            "secretsmanager.BatchGetSecretValue",
        ] {
            assert!(dense(text).is_none(), "{text}");
        }
    }
}
