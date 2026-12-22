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

    /// The name of a pointer to a top-level member.
    pub fn top_level(&self) -> Option<&str> {
        match self.0.as_slice() {
            [only] if only != "*" => Some(only),
            _ => None,
        }
    }

    /// Every match with the pointer that leads to it, or `None` when the part
    /// before the first `*` is not in the document.
    pub fn find<'v>(&self, root: &'v Value) -> Option<Vec<(String, &'v Value)>> {
        let mut found = vec![(String::new(), root)];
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
                    next.push((format!("{path}/{}", escape(part)), child));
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

fn members<'v>(path: &str, value: &'v Value) -> Vec<(String, &'v Value)> {
    match value {
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| (format!("{path}/{}", escape(k)), v))
            .collect(),
        Value::Array(items) => items
            .iter()
            .enumerate()
            .map(|(i, v)| (format!("{path}/{i}"), v))
            .collect(),
        _ => Vec::new(),
    }
}

/// The pointer to the first string leaf that holds `needle`.
pub fn locate(root: &Value, needle: &str) -> Option<String> {
    fn walk(path: &str, value: &Value, needle: &str) -> Option<String> {
        match value {
            Value::String(text) => text.contains(needle).then(|| path.to_string()),
            _ => members(path, value)
                .into_iter()
                .find_map(|(path, value)| walk(&path, value, needle)),
        }
    }
    walk("", root, needle)
}

/// The last segment of a pointer, unescaped.
pub fn last(pointer: &str) -> String {
    unescape(pointer.rsplit('/').next().unwrap_or_default())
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
            Pointer::parse(p)
                .unwrap()
                .find(&doc)
                .map(|found| found.into_iter().map(|(path, _)| path).collect::<Vec<_>>())
        };
        assert_eq!(paths("/a/*/v").unwrap(), ["/a/x/v", "/a/y~1z/v"]);
        assert_eq!(paths("/none/*").unwrap(), Vec::<String>::new());
        assert_eq!(paths("/gone/*"), None);
        assert_eq!(paths("/s/*"), None);
        assert_eq!(locate(&doc, "t").unwrap(), "/s");
        assert_eq!(last("/a/y~1z"), "y/z");
        assert!(Pointer::parse("a").is_err());
    }
}
