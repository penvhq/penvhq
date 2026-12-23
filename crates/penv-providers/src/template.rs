/// Text with `{{ name }}` in it. Substitution is the whole language.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template(Vec<Part>);

/// One placeholder: `{{ name }}` or `{{ name | filter }}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slot<'a> {
    pub name: &'a str,
    pub filter: Option<&'a str>,
}

impl<'a> Slot<'a> {
    pub fn of(text: &'a str) -> Slot<'a> {
        match text.split_once('|') {
            Some((name, filter)) => Slot {
                name: name.trim(),
                filter: Some(filter.trim()),
            },
            None => Slot {
                name: text.trim(),
                filter: None,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    Text(String),
    Name(String),
}

impl Template {
    pub fn parse(text: &str) -> Result<Template, String> {
        let mut parts = Vec::new();
        let mut rest = text;
        while let Some(open) = rest.find("{{") {
            if open > 0 {
                parts.push(Part::Text(rest[..open].to_string()));
            }
            let after = &rest[open + 2..];
            let close = after
                .find("}}")
                .ok_or_else(|| "a {{ has no }}".to_string())?;
            let name = after[..close].trim();
            if name.is_empty() {
                return Err("{{ }} names nothing".into());
            }
            parts.push(Part::Name(name.to_string()));
            rest = &after[close + 2..];
        }
        if !rest.is_empty() {
            parts.push(Part::Text(rest.to_string()));
        }
        Ok(Template(parts))
    }

    pub fn parts(&self) -> &[Part] {
        &self.0
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.iter().filter_map(|part| match part {
            Part::Name(name) => Some(name.as_str()),
            Part::Text(_) => None,
        })
    }

    pub fn slots(&self) -> impl Iterator<Item = Slot<'_>> {
        self.names().map(Slot::of)
    }

    pub fn uses(&self, name: &str) -> bool {
        self.slots().any(|slot| slot.name == name)
    }

    /// The placeholder, when there is nothing beside it.
    pub fn alone(&self) -> Option<Slot<'_>> {
        match self.0.as_slice() {
            [Part::Name(name)] => Some(Slot::of(name)),
            _ => None,
        }
    }

    /// Cut at each `at` in the text. A placeholder is never cut.
    pub fn split(&self, at: char) -> Vec<Template> {
        let mut out = vec![Vec::new()];
        for part in &self.0 {
            let Part::Text(text) = part else {
                out.last_mut().expect("never empty").push(part.clone());
                continue;
            };
            for (i, piece) in text.split(at).enumerate() {
                if i > 0 {
                    out.push(Vec::new());
                }
                if !piece.is_empty() {
                    let last = out.last_mut().expect("never empty");
                    last.push(Part::Text(piece.to_string()));
                }
            }
        }
        out.into_iter().map(Template).collect()
    }

    /// Cut at the first `at` in the text.
    pub fn split_once(&self, at: char) -> Option<(Template, Template)> {
        let has = |part: &Part| matches!(part, Part::Text(text) if text.contains(at));
        let i = self.0.iter().position(has)?;
        let Part::Text(text) = &self.0[i] else {
            return None;
        };
        let (left, right) = text.split_once(at)?;
        let piece = |text: &str| (!text.is_empty()).then(|| Part::Text(text.to_string()));
        let mut before = self.0[..i].to_vec();
        before.extend(piece(left));
        let mut after: Vec<Part> = piece(right).into_iter().collect();
        after.extend_from_slice(&self.0[i + 1..]);
        Some((Template(before), Template(after)))
    }

    /// The text it was parsed from, spaced one way.
    pub fn source(&self) -> String {
        let parts = self.0.iter().map(|part| match part {
            Part::Text(text) => text.clone(),
            Part::Name(name) => format!("{{{{ {name} }}}}"),
        });
        parts.collect()
    }

    /// Both halves through a function; the first error wins.
    pub fn render<E>(
        &self,
        mut text: impl FnMut(&str) -> String,
        mut name: impl FnMut(&str) -> Result<String, E>,
    ) -> Result<String, E> {
        let mut out = String::new();
        for part in &self.0 {
            match part {
                Part::Text(t) => out.push_str(&text(t)),
                Part::Name(n) => out.push_str(&name(n)?),
            }
        }
        Ok(out)
    }
}

/// Percent-encodes what a URL cannot hold as written, and keeps its delimiters.
pub fn encode_literal(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?%".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub fn decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let hex = (bytes[at] == b'%')
            .then(|| text.get(at + 1..at + 3))
            .flatten()
            .and_then(|pair| u8::from_str_radix(pair, 16).ok());
        match hex {
            Some(byte) => {
                out.push(byte);
                at += 3;
            }
            None => {
                out.push(bytes[at]);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl From<Vec<Part>> for Template {
    fn from(parts: Vec<Part>) -> Template {
        Template(parts)
    }
}
