use std::fmt;
use std::rc::Rc;

use serde_json::Value;

use crate::template::Template;

/// A JSON Pointer whose `*` segment matches every member of an object or array.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pointer(Vec<String>);

impl Pointer {
    pub fn parse(text: &str) -> Result<Pointer, &'static str> {
        let Some(rest) = text.strip_prefix('/') else {
            return Err("a JSON Pointer starts with /");
        };
        Ok(Pointer(rest.split('/').map(unescape).collect()))
    }

    /// As it is written in a file.
    pub fn text(&self) -> String {
        let parts = self.0.iter().map(|part| format!("/{}", escape(part)));
        parts.collect()
    }

    /// Whether one is at, above or inside the other. `*` may be any part.
    pub fn touches(&self, other: &Pointer) -> bool {
        let same = |(a, b): (&String, &String)| a == b || a == "*" || b == "*";
        self.0.iter().zip(&other.0).all(same)
    }

    /// The name of the field it points at.
    pub fn last(&self) -> Option<&str> {
        self.0.last().map(String::as_str)
    }

    pub fn has_star(&self) -> bool {
        self.0.iter().any(|part| part == "*")
    }

    /// The part up to the last `*`, and the pointer inside each of its matches.
    pub fn rows(&self) -> Option<(Pointer, Pointer)> {
        let star = self.0.iter().rposition(|part| part == "*")?;
        let (rows, rest) = self.0.split_at(star + 1);
        Some((Pointer(rows.to_vec()), Pointer(rest.to_vec())))
    }

    /// This pointer, going on with `inside` from where it ends.
    pub fn join(&self, inside: &Pointer) -> Pointer {
        Pointer(self.0.iter().chain(&inside.0).cloned().collect())
    }

    /// The part before the first `*`.
    pub fn parent(&self) -> Pointer {
        let parts = self.0.iter().take_while(|part| *part != "*");
        Pointer(parts.cloned().collect())
    }

    /// Every match with the path that leads to it, or `None` when a part is
    /// missing or a `*` stands on no list: what is passed over would be lost.
    pub fn find<'v>(&'v self, root: &'v Value) -> Option<Vec<(Path<'v>, &'v Value)>> {
        let mut found = vec![(Path::default(), root)];
        for part in &self.0 {
            let mut next = Vec::new();
            for (path, value) in found {
                if part == "*" {
                    match value {
                        Value::Object(_) | Value::Array(_) => next.extend(members(&path, value)),
                        _ => return None,
                    }
                } else {
                    next.push((path.join(Key::Name(part)), child(value, part)?));
                }
            }
            found = next;
        }
        Some(found)
    }

    /// Every match, with what is missing on the way passed over.
    pub fn every<'v>(&self, root: &'v Value) -> Vec<&'v Value> {
        self.0.iter().fold(vec![root], |found, part| {
            let next = found.into_iter().flat_map(|value| match value {
                Value::Object(map) if part == "*" => map.values().collect(),
                Value::Array(items) if part == "*" => items.iter().collect(),
                _ => child(value, part).into_iter().collect::<Vec<_>>(),
            });
            next.collect()
        })
    }

    pub fn one<'v>(&self, root: &'v Value) -> Option<&'v Value> {
        self.0
            .iter()
            .try_fold(root, |value, part| child(value, part))
    }
}

fn child<'v>(value: &'v Value, part: &str) -> Option<&'v Value> {
    match value {
        Value::Object(map) => map.get(part),
        // `0` alone is the first: an address that says `00` is another one.
        Value::Array(items) => {
            let index = part == "0" || part.starts_with(|c: char| ('1'..='9').contains(&c));
            let index = index.then(|| part.parse::<usize>().ok()).flatten();
            index.and_then(|i| items.get(i))
        }
        _ => None,
    }
}

/// A pointer with `{{ environment }}` in it. A value stays inside its part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PointerTemplate(Vec<Template>);

impl PointerTemplate {
    pub fn parse(text: &str) -> Result<PointerTemplate, String> {
        let Some(rest) = text.strip_prefix('/') else {
            return Err("a JSON Pointer starts with /".into());
        };
        let parts = rest.split('/').map(|part| Template::parse(&unescape(part)));
        Ok(PointerTemplate(parts.collect::<Result<_, _>>()?))
    }

    pub fn parts(&self) -> &[Template] {
        &self.0
    }

    pub fn ends_in_star(&self) -> bool {
        self.0.last().is_some_and(|part| part.source() == "*")
    }

    /// With `*` for each part that an address fills.
    pub fn shape(&self) -> Pointer {
        let parts = self.0.iter().map(|part| match part.names().next() {
            Some(_) => "*".to_string(),
            None => part.source(),
        });
        Pointer(parts.collect())
    }

    pub fn render<E>(&self, mut name: impl FnMut(&str) -> Result<String, E>) -> Result<Pointer, E> {
        let parts = self.0.iter();
        let parts = parts.map(|part| part.render(str::to_string, &mut name));
        Ok(Pointer(parts.collect::<Result<_, E>>()?))
    }
}

/// Where a match is. Matches share their parents: a long key above many of
/// them is held once.
#[derive(Debug, Clone, Default)]
pub struct Path<'v>(Option<Rc<Link<'v>>>);

#[derive(Debug)]
struct Link<'v> {
    parent: Path<'v>,
    key: Key<'v>,
}

#[derive(Debug, Clone, Copy)]
enum Key<'v> {
    Name(&'v str),
    Index(usize),
}

impl<'v> Path<'v> {
    fn join(&self, key: Key<'v>) -> Path<'v> {
        let parent = self.clone();
        Path(Some(Rc::new(Link { parent, key })))
    }

    /// The member name or index of the match itself.
    pub fn last(&self) -> String {
        match self.0.as_ref().map(|link| link.key) {
            Some(Key::Name(name)) => name.to_string(),
            Some(Key::Index(i)) => i.to_string(),
            None => String::new(),
        }
    }
}

impl fmt::Display for Path<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(link) = &self.0 else { return Ok(()) };
        write!(f, "{}/{}", link.parent, escape(&self.last()))
    }
}

fn members<'v>(path: &Path<'v>, value: &'v Value) -> Vec<(Path<'v>, &'v Value)> {
    match value {
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| (path.join(Key::Name(k)), v))
            .collect(),
        Value::Array(items) => items
            .iter()
            .enumerate()
            .map(|(i, v)| (path.join(Key::Index(i)), v))
            .collect(),
        _ => Vec::new(),
    }
}

/// The pointer to the first string leaf that `is` accepts.
pub fn locate(root: &Value, is: &dyn Fn(&str) -> bool) -> Option<String> {
    fn walk(path: &Path, value: &Value, is: &dyn Fn(&str) -> bool) -> Option<String> {
        match value {
            Value::String(text) => is(text).then(|| path.to_string()),
            _ => members(path, value)
                .into_iter()
                .find_map(|(path, value)| walk(&path, value, is)),
        }
    }
    walk(&Path::default(), root, is)
}

fn escape(part: &str) -> String {
    part.replace('~', "~0").replace('/', "~1")
}

fn unescape(part: &str) -> String {
    part.replace("~1", "/").replace("~0", "~")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_star_walks_members_and_a_missing_parent_is_not_an_empty_list() {
        let doc = json!({"a": {"x": {"v": 1}, "y/z": {"v": 2}}, "none": {}, "s": "t"});
        let paths = |p: &str| {
            let pointer = Pointer::parse(p).unwrap();
            let found = pointer.find(&doc);
            found.map(|found| {
                let paths = found.into_iter().map(|(path, _)| path.to_string());
                paths.collect::<Vec<_>>()
            })
        };
        assert_eq!(paths("/a/*/v").unwrap(), ["/a/x/v", "/a/y~1z/v"]);
        assert_eq!(paths("/none/*").unwrap(), Vec::<String>::new());
        assert_eq!(paths("/gone/*"), None);
        assert_eq!(paths("/s/*"), None);
        // A list that one of several has not is no empty list.
        assert_eq!(paths("/a/*/v/*"), None);
        assert_eq!(paths("/a/*/gone/*"), None);
        assert_eq!(locate(&doc, &|text| text == "t").unwrap(), "/s");
        let star = Pointer::parse("/a/*").unwrap();
        assert_eq!(star.find(&doc).unwrap()[1].0.last(), "y/z");
        assert!(Pointer::parse("a").is_err());
    }

    #[test]
    fn an_index_is_written_one_way() {
        let doc = json!({"a": ["first", "second"], "b": {"00": "member"}});
        let one = |p: &str| Pointer::parse(p).unwrap().one(&doc).cloned();
        assert_eq!(one("/a/0"), Some("first".into()));
        assert_eq!(one("/a/1"), Some("second".into()));
        assert_eq!(one("/b/00"), Some("member".into()));
        for other in ["/a/00", "/a/01", "/a/+1", "/a/2", "/a/-", "/a/"] {
            assert_eq!(one(other), None, "{other}");
        }
    }
}
