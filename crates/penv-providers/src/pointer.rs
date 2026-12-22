use std::fmt;
use std::rc::Rc;

use serde_json::Value;

/// A JSON Pointer whose `*` segment matches every member of an object or array.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pointer(Vec<String>);

impl Pointer {
    pub fn parse(text: &str) -> Result<Pointer, &'static str> {
        let Some(rest) = text.strip_prefix('/') else {
            return Err("a JSON Pointer starts with /");
        };
        Ok(Pointer(rest.split('/').map(unescape).collect()))
    }

    pub fn has_star(&self) -> bool {
        self.0.iter().any(|part| part == "*")
    }

    pub fn ends_in_star(&self) -> bool {
        self.0.last().is_some_and(|part| part == "*")
    }

    /// The part up to the last `*`, and the pointer inside each of its matches.
    pub fn rows(&self) -> Option<(Pointer, Pointer)> {
        let star = self.0.iter().rposition(|part| part == "*")?;
        let (rows, rest) = self.0.split_at(star + 1);
        Some((Pointer(rows.to_vec()), Pointer(rest.to_vec())))
    }

    /// The part before the first `*`.
    pub fn parent(&self) -> Pointer {
        let parts = self.0.iter().take_while(|part| *part != "*");
        Pointer(parts.cloned().collect())
    }

    /// Every match with the path that leads to it, or `None` when the part
    /// before the first `*` is not in the document.
    pub fn find<'v>(&'v self, root: &'v Value) -> Option<Vec<(Path<'v>, &'v Value)>> {
        let mut found = vec![(Path::default(), root)];
        let mut starred = false;
        for part in &self.0 {
            let mut next = Vec::new();
            for (path, value) in found {
                if part == "*" {
                    match value {
                        Value::Object(_) | Value::Array(_) => next.extend(members(&path, value)),
                        _ if starred => {}
                        _ => return None,
                    }
                } else if let Some(child) = child(value, part) {
                    next.push((path.join(Key::Name(part)), child));
                } else if !starred {
                    return None;
                }
            }
            starred |= part == "*";
            found = next;
        }
        Some(found)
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
        Value::Array(items) => part.parse::<usize>().ok().and_then(|i| items.get(i)),
        _ => None,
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
        assert_eq!(locate(&doc, &|text| text == "t").unwrap(), "/s");
        let star = Pointer::parse("/a/*").unwrap();
        assert_eq!(star.find(&doc).unwrap()[1].0.last(), "y/z");
        assert!(Pointer::parse("a").is_err());
    }
}
