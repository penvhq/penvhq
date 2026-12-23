//! The address in `@penv=provider:org/project`, and the rule that keeps two
//! addresses from ever being one place.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::engine::Names;
use crate::reader::is_word;
use crate::spec::{ADDRESS, Spec};
use crate::template::{Part, Slot, Template, decode};

/// What the environment gives, by placeholder name.
pub type Given = BTreeMap<String, String>;

/// A refusal in penv's words: the message and the fix.
type Refusal = (String, String);

/// `project`, or `org/project...`: with more than one part the first is the org.
pub fn split(address: &str) -> (&str, &str) {
    address.split_once('/').unwrap_or(("", address))
}

/// `cloudflare.workers/api` has no colon. What its author meant, if this is one.
pub fn missing_colon(address: &str) -> Option<String> {
    if address.contains(':') {
        return None;
    }
    let (provider, rest) = address.split_once('/')?;
    let (folder, name) = provider.split_once('.')?;
    (is_word(folder) && is_word(name)).then(|| format!("{provider}:{rest}"))
}

#[derive(Clone, Copy)]
pub struct Parts<'a> {
    pub org: &'a str,
    pub project: &'a str,
    /// The vendor's name for it.
    pub environment: &'a str,
}

impl Parts<'_> {
    fn of(&self, name: &str) -> &str {
        match name {
            "org" => self.org,
            "project" => self.project,
            _ => self.environment,
        }
    }

    pub fn names(&self) -> Names {
        let names = ADDRESS.iter();
        names
            .map(|name| (name.to_string(), Value::from(self.of(name))))
            .collect()
    }

    /// Whether these parts can stand in a request, and are the ones the file takes.
    pub fn check(&self, spec: &Spec, name: Option<&str>) -> Result<(), Refusal> {
        let good = |part: &str| {
            part.starts_with(|c: char| c.is_ascii_alphanumeric())
                && !part.contains("..")
                && !part.ends_with(' ')
                && part
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._- ".contains(c))
        };
        if !(self.org.is_empty() || good(self.org))
            || !self.project.split('/').all(good)
            || !good(self.environment)
        {
            return Err((
                "A part of the address has a character penv does not send.".into(),
                "Start each part with a letter or digit, and use only letters, digits, '.', '_', '-' and spaces, with no '..' and no space at the end.".into(),
            ));
        }
        let word = spec.provider(name);
        match (spec.uses(name, "org"), self.org.is_empty()) {
            (true, true) => Err((
                format!("{} needs two parts in its address.", spec.title),
                format!("Write # @penv={word}:<org>/<project>."),
            )),
            (false, false) => Err((
                format!(
                    "{} has one part in its address, and this one has two.",
                    spec.title
                ),
                format!("Write # @penv={word}:<project>."),
            )),
            _ => Ok(()),
        }
    }

    /// `api` + `eu-production` and `api-eu` + `production` would both be
    /// `api-eu-production` in `{{ project }}-{{ environment }}`. So a part may
    /// not hold the text that joins it to the part before it: then the last
    /// joint in the text is the real one, and each text has one address. Text
    /// with a slash is always sure: only the project may hold one. `mapped`: the
    /// names in the config, which may hold what a variable's name cannot.
    pub fn clash(
        &self,
        spec: &Spec,
        name: Option<&str>,
        given: &Given,
        mapped: &BTreeSet<String>,
    ) -> Result<(), Refusal> {
        // Only a setting: a refusal shows the joint, and a credential is a secret.
        let settings = spec.settings.iter();
        let settings: Given = settings
            .filter_map(|var| Some((var.name.clone(), given.get(&var.name)?.clone())))
            .collect();
        let headers = spec.headers.iter();
        let headers = headers.map(|(name, text)| (format!("Headers.{name}"), text.clone()));
        let stores = spec.stores_of(name).flat_map(|(_, store)| store.strings());
        for (field, text) in headers.chain(stores) {
            // `%2D` and `-` are one text to a vendor, and `+` in a query is a space.
            let encoded = field.ends_with(".Request");
            if let Some((part, joint)) = self.clash_in(&text, encoded, &settings, mapped) {
                let vendor = &spec.title;
                // Only an environment has a name of its own in the config.
                let fix = match part {
                    "environment" => format!(
                        "Give the environment a name without \"{joint}\" in penv, or map it to a name without \"{joint}\" under [providers.{}.environments] in .penv/config.toml.",
                        spec.folder
                    ),
                    part => format!("Use {} without \"{joint}\" in it.", article(part)),
                };
                return Err((
                    format!(
                        "The {part} of this address holds \"{joint}\", which {vendor}'s name for the place puts beside it, so another address could mean the same place."
                    ),
                    fix,
                ));
            }
        }
        Ok(())
    }

    /// The part that may not hold the text beside it, and that text.
    fn clash_in(
        &self,
        text: &Template,
        encoded: bool,
        given: &Given,
        mapped: &BTreeSet<String>,
    ) -> Option<(&'static str, String)> {
        let slots = text.slots().map(|slot| slot.name);
        let slots: Vec<_> = slots.filter(|slot| !given.contains_key(*slot)).collect();
        let once = slots.iter().filter(|slot| **slot == "name").count() == 1;
        let ends_in_name = once && slots.last() == Some(&"name");
        let starts_with_name = once && slots.first() == Some(&"name");
        let mut before: Option<&str> = None;
        // Cut where an id stands whose text nobody knows here.
        let mut joint = vec![String::new()];
        // The parts a variable's name could take text from, each with the text after it.
        let mut open: Vec<(&'static str, String)> = Vec::new();
        for part in text.parts() {
            let last = joint.last_mut().expect("never empty");
            let name = match part {
                Part::Text(text) if encoded => {
                    last.push_str(&decode(&text.replace('+', " ")));
                    continue;
                }
                Part::Text(text) => {
                    last.push_str(text);
                    continue;
                }
                Part::Name(name) => Slot::of(name).name,
            };
            let address = ADDRESS.into_iter().find(|part| *part == name);
            if address.is_none() && name != "name" {
                match given.get(name) {
                    Some(text) => last.push_str(text),
                    None => joint.push(String::new()),
                }
                continue;
            }
            let texts = std::mem::replace(&mut joint, vec![String::new()]);
            // Seen from the end that the name is at, it ends where this text starts.
            let told = texts.len() == 1 && no_name_holds(&texts[0], mapped);
            if told && starts_with_name && before == Some("name") {
                before = Some(name);
                continue;
            }
            if told && ends_in_name && name == "name" {
                return None;
            }
            let texts: Vec<_> = texts.into_iter().filter(|text| !text.is_empty()).collect();
            // Only a project holds slashes, so the first one after the part before
            // it is this one. A variable's name holds none.
            let sure = texts.iter().any(|text| text.contains('/'));
            let since = ADDRESS.into_iter().find(|part| before == Some(part));
            if sure {
                open.clear();
            } else if let (Some(since), Some(text)) = (since, texts.first()) {
                open.push((since, text.clone()));
            }
            if let Some(part) = address {
                if !sure
                    && before.is_some_and(|before| before != part)
                    && let Some(text) = texts.last()
                    && again(text, self.of(part))
                {
                    return Some((part, text.clone()));
                }
            } else {
                let mut open = std::mem::take(&mut open).into_iter();
                let clash = open.find(|(part, text)| early(self.of(part), text));
                if clash.is_some() {
                    return clash;
                }
            }
            before = Some(name);
        }
        None
    }
}

/// Whether `joint` has a character that no variable's name has.
fn no_name_holds(joint: &str, mapped: &BTreeSet<String>) -> bool {
    let odd = |c: char| !(c.is_ascii_alphanumeric() || c == '_');
    let mut odd = joint.chars().filter(|c| odd(*c));
    odd.any(|c| !mapped.iter().any(|name| name.contains(c)))
}

/// Whether `joint` comes again after it starts, in `joint` + `part`.
fn again(joint: &str, part: &str) -> bool {
    let whole = format!("{joint}{part}");
    let from = joint.chars().next().map_or(0, char::len_utf8);
    from > 0 && whole[from..].contains(joint)
}

/// Whether `joint` comes before its own place, in `part` + `joint`.
fn early(part: &str, joint: &str) -> bool {
    format!("{part}{joint}").find(joint) != Some(part.len())
}

fn article(part: &str) -> String {
    if part == "project" {
        "a project".into()
    } else {
        format!("an {part}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: BTreeSet<String> = BTreeSet::new();

    /// Every text of up to three letters from `letters`, that an address takes.
    fn words(letters: &[&str], slash: bool) -> Vec<String> {
        let mut out = vec![String::new()];
        let mut from = 0;
        for _ in 0..4 {
            let to = out.len();
            for i in from..to {
                for letter in letters {
                    out.push(format!("{}{letter}", out[i]));
                }
            }
            from = to;
        }
        let good = |part: &str| {
            part.starts_with(|c: char| c.is_ascii_alphanumeric()) && !part.contains("..")
        };
        out.retain(|word| word.split('/').all(good) && (slash || !word.contains('/')));
        out
    }

    fn render(text: &Template, parts: &Parts) -> String {
        let name = |name: &str| Ok::<_, ()>(parts.of(name).to_string());
        text.render(str::to_string, name).unwrap()
    }

    #[test]
    fn no_two_accepted_addresses_are_one_text() {
        let given = Given::new();
        for (text, letters) in [
            ("{{ project }}-{{ environment }}", vec!["a", "b", "-", "/"]),
            ("{{ project }}--{{ environment }}", vec!["a", "-", "/"]),
            ("{{ project }}-a-{{ environment }}", vec!["a", "-", "/"]),
            ("{{ project }}aa{{ environment }}", vec!["a", "b", "-"]),
            ("{{ project }} {{ environment }}", vec!["a", "b", " ", "/"]),
            ("{{ environment }}_{{ project }}", vec!["a", "_", "/"]),
            ("{{ environment }}/{{ project }}", vec!["a", "b", "/"]),
            ("{{ project }}/{{ environment }}", vec!["a", "b", "/"]),
            ("x-{{ project }}-x-{{ environment }}-x", vec!["a", "x", "-"]),
        ] {
            let template = Template::parse(text).unwrap();
            let mut seen: BTreeMap<String, (String, String)> = BTreeMap::new();
            let (mut taken, mut refused) = (0, 0);
            let environments = words(&letters, false);
            for project in words(&letters, true) {
                for environment in &environments {
                    let parts = Parts {
                        org: "",
                        project: &project,
                        environment,
                    };
                    if parts.clash_in(&template, false, &given, &NONE).is_some() {
                        refused += 1;
                        continue;
                    }
                    taken += 1;
                    let here = (project.clone(), environment.clone());
                    if let Some(other) = seen.insert(render(&template, &parts), here.clone()) {
                        panic!("{text}: {other:?} and {here:?}");
                    }
                }
            }
            assert!(taken > 0, "{text}");
            // A slash is in a project alone, so it never hides where one starts or ends.
            assert_eq!(refused == 0, text.contains('/'), "{text}");
        }
    }

    #[test]
    fn three_parts_are_one_text_for_one_address() {
        let (orgs, projects) = (words(&["a", "-"], false), words(&["a", "-", "/"], true));
        for text in [
            "{{ org }}/{{ project }}-{{ environment }}",
            "{{ org }}/{{ project }}/{{ environment }}",
            "{{ org }}-{{ project }}/{{ environment }}",
            "{{ environment }}-{{ org }}/{{ project }}",
            "{{ org }}/{{ environment }}/{{ project }}",
            "{{ project }}/{{ org }}-{{ environment }}",
        ] {
            let template = Template::parse(text).unwrap();
            let mut seen = BTreeMap::new();
            for org in &orgs {
                for project in &projects {
                    for environment in &orgs {
                        let parts = Parts {
                            org,
                            project,
                            environment,
                        };
                        if parts
                            .clash_in(&template, false, &Given::new(), &NONE)
                            .is_none()
                        {
                            let here = (org, project, environment);
                            let text = render(&template, &parts);
                            assert!(seen.insert(text, here).is_none(), "{here:?}");
                        }
                    }
                }
            }
            assert!(seen.len() > 100, "{text}");
        }
        let secret = Template::parse("{{ org }}/{{ project }}/{{ environment }}").unwrap();
        let parts = Parts {
            org: "acme",
            project: "platform/api",
            environment: "production",
        };
        assert!(
            parts
                .clash_in(&secret, false, &Given::new(), &NONE)
                .is_none()
        );
    }

    #[test]
    fn a_name_at_the_end_never_takes_text_from_an_address() {
        let (words, names) = (words(&["a", "_"], false), ["a", "_a", "a_a", "_a_a", "__a"]);
        for text in [
            "{{ project }}_{{ environment }}_{{ name }}",
            "{{ project }}_{{ environment }}a_{{ name }}",
            "{{ project }}__{{ environment }}_{{ name }}",
            "{{ org }}/{{ project }}_{{ environment }}_{{ name }}",
            "{{ project }}_{{ environment }}/{{ name }}",
        ] {
            let template = Template::parse(text).unwrap();
            let mut seen = BTreeMap::new();
            for project in &words {
                for environment in &words {
                    let parts = Parts {
                        org: "acme",
                        project,
                        environment,
                    };
                    if parts
                        .clash_in(&template, false, &Given::new(), &NONE)
                        .is_some()
                    {
                        continue;
                    }
                    for name in names {
                        let slot = |slot: &str| match slot {
                            "name" => Ok::<_, ()>(name.to_string()),
                            part => Ok(parts.of(part).to_string()),
                        };
                        let whole = template.render(str::to_string, slot).unwrap();
                        let here = (project, environment, name);
                        if let Some(other) = seen.insert(whole, here) {
                            panic!("{text}: {other:?} and {here:?}");
                        }
                    }
                }
            }
            assert!(seen.len() > names.len(), "{text}");
        }
    }

    /// Refuses what it must, and nothing that a name cannot be mistaken for.
    #[test]
    fn a_text_no_name_can_hold_ends_the_name() {
        let words = words(&["a", "-", "_"], false);
        let plain = ["a", "_a", "a_a", "_", "aa"];
        let odd = ["a-a", "-a", "a-", "-"];
        let mapped: BTreeSet<String> = odd.iter().map(|name| name.to_string()).collect();
        for text in [
            "{{ project }}-{{ environment }}-{{ name }}",
            "{{ project }}_{{ environment }}-{{ name }}",
            "{{ project }}-{{ environment }}_{{ name }}",
            "{{ project }}-{{ environment }}--{{ name }}",
            "{{ project }}-{{ environment }}_-a{{ name }}",
            "{{ project }}-{{ environment }}a-_{{ name }}-x",
            "{{ name }}-{{ project }}_{{ environment }}",
            "{{ name }}_-{{ project }}-{{ environment }}",
            "{{ project }}-{{ name }}-{{ environment }}",
            "{{ environment }}-{{ name }}",
            "{{ name }}-{{ environment }}",
        ] {
            let template = Template::parse(text).unwrap();
            for (names, mapped) in [
                (plain.to_vec(), &NONE),
                ([&plain[..], &odd].concat(), &mapped),
            ] {
                let mut seen = BTreeMap::new();
                for project in words.iter().filter(|_| text.contains("project")) {
                    for environment in &words {
                        let parts = Parts {
                            org: "",
                            project,
                            environment,
                        };
                        let given = Given::new();
                        if parts.clash_in(&template, false, &given, mapped).is_some() {
                            continue;
                        }
                        for name in &names {
                            let slot = |slot: &str| match slot {
                                "name" => Ok::<_, ()>(name.to_string()),
                                part => Ok(parts.of(part).to_string()),
                            };
                            let whole = template.render(str::to_string, slot).unwrap();
                            let here = (project, environment, *name);
                            if let Some(other) = seen.insert(whole, here) {
                                panic!("{text}: {other:?} and {here:?}");
                            }
                        }
                    }
                }
            }
        }
        let clash = |text: &str, project, environment, mapped: &BTreeSet<String>| {
            let parts = Parts {
                org: "",
                project,
                environment,
            };
            let text = Template::parse(text).unwrap();
            parts.clash_in(&text, false, &Given::new(), mapped)
        };
        let both = "{{ project }}-{{ environment }}-{{ name }}";
        assert_eq!(clash(both, "my-api", "production", &NONE), None);
        assert!(clash(both, "api", "eu-production", &NONE).is_some());
        assert!(clash(both, "my-api", "production", &mapped).is_some());
        for one in [
            "{{ environment }}-{{ name }}",
            "{{ name }}-{{ environment }}",
        ] {
            assert_eq!(clash(one, "api", "eu-production", &NONE), None);
            assert!(clash(one, "api", "eu-production", &mapped).is_some());
        }
        // `{{ name }}` may hold _ and letters.
        let low = "{{ project }}_{{ environment }}_{{ name }}";
        assert!(clash(low, "a_b", "c", &NONE).is_some());
        assert!(clash(low, "a", "b_c", &NONE).is_some());
    }

    #[test]
    fn the_part_and_the_text_are_named() {
        let text = |text: &str| Template::parse(text).unwrap();
        let parts = |project, environment| Parts {
            org: "acme",
            project,
            environment,
        };
        let given = Given::from([("sep".to_string(), "--".to_string())]);
        let joined = text("{{ project }}-{{ environment }}");
        let clash =
            |parts: Parts, text: &Template, encoded| parts.clash_in(text, encoded, &given, &NONE);
        assert_eq!(
            clash(parts("api", "eu-production"), &joined, false),
            Some(("environment", "-".to_string()))
        );
        assert_eq!(clash(parts("api-eu", "production"), &joined, false), None);
        // The text a setting adds counts, and so does an encoded one in a URL.
        let set = text("{{ project }}.{{ sep }}{{ environment }}");
        assert!(clash(parts("api", "a.--b"), &set, false).is_some());
        let encoded = text("{{ project }}%2D{{ environment }}");
        assert!(clash(parts("api", "a-b"), &encoded, true).is_some());
        // The text after a part and before the name: prod + eu_KEY is prod_eu + KEY.
        let named = text("x/{{ environment }}_{{ name }}");
        assert!(clash(parts("api", "prod_eu"), &named, false).is_some());
        assert!(clash(parts("api", "prod"), &named, false).is_none());
        let deep = text("/{{ project }}/{{ environment }}/{{ name }}");
        assert!(clash(parts("team/api", "prod"), &deep, false).is_none());
    }

    #[test]
    fn an_address_is_split_at_its_first_slash() {
        assert_eq!(split("api"), ("", "api"));
        assert_eq!(split("acme/api"), ("acme", "api"));
        assert_eq!(split("acme/team/api"), ("acme", "team/api"));
        assert_eq!(
            missing_colon("cloudflare.workers/api").as_deref(),
            Some("cloudflare.workers:api")
        );
        for fine in [
            "acme/api",
            "cloudflare.workers:a/b",
            "Acme.io/api",
            "a.b.c/d",
        ] {
            assert_eq!(missing_colon(fine), None, "{fine}");
        }
    }
}
