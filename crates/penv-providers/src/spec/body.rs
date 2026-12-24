use std::collections::BTreeSet;

use serde_json::Value;

use crate::template::Template;

/// The JSON a step sends, with placeholders in its text and its members' names.
#[derive(Debug, Clone, PartialEq)]
pub enum Body {
    Text(Template),
    Plain(Value),
    List(Vec<Body>),
    Map(Vec<(Template, Body)>),
}

impl Body {
    /// Its texts and its members' names.
    pub fn templates(&self) -> Vec<&Template> {
        match self {
            Body::Text(text) => vec![text],
            Body::Plain(_) => Vec::new(),
            Body::List(items) => items.iter().flat_map(Body::templates).collect(),
            Body::Map(items) => items
                .iter()
                .flat_map(|(key, item)| [key].into_iter().chain(item.templates()))
                .collect(),
        }
    }

    pub fn holds(&self, names: &BTreeSet<String>) -> bool {
        let mut texts = self.templates().into_iter();
        texts.any(|text| has(text, names))
    }

    /// Whether a part of it repeats for each variable: the innermost list item
    /// that holds one of `names`, or the member keyed by one.
    pub fn repeats(&self, names: &BTreeSet<String>) -> bool {
        match self {
            Body::Text(_) | Body::Plain(_) => false,
            Body::List(items) => items.iter().any(|item| item.holds(names)),
            Body::Map(items) => items
                .iter()
                .any(|(key, item)| has(key, names) || item.repeats(names)),
        }
    }

    /// Whether the member named for a variable would have the name of another
    /// member beside it. `text` is a member's name with everything filled in.
    pub fn hides(&self, text: &dyn Fn(&Template) -> Option<String>) -> bool {
        match self {
            Body::Text(_) | Body::Plain(_) => false,
            Body::List(items) => items.iter().any(|item| item.hides(text)),
            Body::Map(items) => {
                let named = items.iter().filter(|(key, _)| key.uses("name"));
                let mut named = named.filter_map(|(key, _)| text(key));
                named.any(|name| {
                    let others = items.iter().filter(|(key, _)| !key.uses("name"));
                    let mut others = others.filter_map(|(key, _)| text(key));
                    others.any(|other| other == name)
                }) || items.iter().any(|(_, item)| item.hides(text))
            }
        }
    }

    /// Whether one of `words` stands outside every part that repeats for `names`.
    pub fn outside(&self, names: &BTreeSet<String>, words: &BTreeSet<String>) -> bool {
        match self {
            Body::Text(text) => has(text, words),
            Body::Plain(_) => false,
            Body::List(items) => items.iter().any(|item| {
                let repeats = item.holds(names) && !item.repeats(names);
                !repeats && item.outside(names, words)
            }),
            Body::Map(items) => items.iter().any(|(key, item)| {
                let repeats = has(key, names) && !item.repeats(names);
                !repeats && (has(key, words) || item.outside(names, words))
            }),
        }
    }
}

pub fn has(text: &Template, names: &BTreeSet<String>) -> bool {
    text.slots().any(|slot| names.contains(slot.name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(text: &str) -> Body {
        Body::Text(Template::parse(text).unwrap())
    }

    fn map(items: &[(&str, Body)]) -> Body {
        let items = items.iter().cloned();
        Body::Map(
            items
                .map(|(key, item)| (Template::parse(key).unwrap(), item))
                .collect(),
        )
    }

    #[test]
    fn the_innermost_item_or_the_member_named_for_the_variable_repeats() {
        let set = |words: &[&str]| words.iter().map(|w| w.to_string()).collect();
        let (name, value): (BTreeSet<_>, BTreeSet<_>) = (set(&["name"]), set(&["value"]));
        let row = map(&[("k", text("{{ name }}")), ("v", text("{{ value }}"))]);
        let keyed = map(&[("{{ name }}", row.clone())]);
        let nested = map(&[
            ("k", text("{{ name }}")),
            ("values", Body::List(vec![text("{{ value }}")])),
        ]);
        for body in [
            Body::List(vec![row.clone()]),
            map(&[("secrets", Body::List(vec![row.clone()]))]),
            keyed.clone(),
            map(&[("env", keyed)]),
            Body::List(vec![nested]),
            Body::List(vec![text("{{ name }}")]),
        ] {
            assert!(body.repeats(&name), "{body:?}");
            assert!(!body.outside(&name, &name) && !body.outside(&name, &value));
        }
        assert!(!row.repeats(&name) && row.outside(&name, &name));
        let both = map(&[
            ("first", text("{{ name }}")),
            ("all", Body::List(vec![row])),
        ]);
        assert!(both.repeats(&name) && both.outside(&name, &name));
    }
}
