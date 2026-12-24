use std::collections::{BTreeMap, BTreeSet};

use crypto_box::{KEY_SIZE, SecretKey};
use penv_cloud::api::encode_segment;
use penv_cloud::{b64, sha256_hex};
use serde_json::Value;

use crate::case::{Case, Form, Planted};
use crate::spec::Spec;
use crate::template::Template;

/// How much longer a sealed text is.
const SEALBYTES: usize = 48;

/// The values of one run, and the only way back from a value to its placeholder.
pub struct Canaries {
    pub values: BTreeMap<Planted, String>,
    secret: BTreeSet<Planted>,
    /// Opens what a write sealed to `{{ fake.public_key }}`.
    key: SecretKey,
}

/// What `{{ fake.request_id }}` stands for: every attempt of a case has it.
pub const REQUEST_ID: &str = "11111111-2222-4333-8444-555555555555";
/// Before a value that was sent sealed, once it is opened.
const SEALED: &str = "sealed:";

impl Canaries {
    pub fn new(spec: &Spec, cases: &BTreeMap<String, Case>, seed: u64) -> Canaries {
        let core = |planted: &Planted| {
            let hash = sha256_hex(format!("{seed}{}", planted.placeholder()).as_bytes());
            format!("c{}", &hash[..20])
        };
        let mut values = BTreeMap::new();
        let mut secret = BTreeSet::new();
        for planted in cases.values().flat_map(Case::planted) {
            // What a naive parser, template or shell gets wrong.
            values.insert(planted.clone(), format!("{}\"\n$x\\y'", core(&planted)));
            secret.insert(planted);
        }
        for var in &spec.credentials {
            let planted = Planted::Fake(var.name.clone());
            values.insert(planted.clone(), format!("{}\"$x'", core(&planted)));
            secret.insert(planted);
        }
        for var in &spec.settings {
            let planted = Planted::Fake(var.name.clone());
            let core = core(&planted);
            let value = if spec.url_setting() == Some(&var.name) {
                format!("https://{core}.example")
            } else {
                core
            };
            secret.remove(&planted);
            values.insert(planted, value);
        }
        let key = sha256_hex(format!("{seed} sealed").as_bytes());
        let key: Vec<u8> = key.bytes().take(KEY_SIZE).collect();
        let key = SecretKey::from_slice(&key).expect("as long as a key");
        for (name, value) in [
            ("request_id", REQUEST_ID.to_string()),
            ("public_key", b64::encode(key.public_key().as_bytes())),
        ] {
            let planted = Planted::Fake(name.into());
            if values.contains_key(&planted) {
                secret.remove(&planted);
                values.insert(planted, value);
            }
        }
        Canaries {
            values,
            secret,
            key,
        }
    }

    /// A sent body as a case writes it: sealed text opened, and JSON that is
    /// text read as JSON, since its spaces and order say nothing.
    pub fn plain(&self, body: Value) -> Value {
        match body {
            Value::String(text) => {
                if text.starts_with('{')
                    && let Ok(json) = serde_json::from_str::<Value>(&text)
                {
                    return self.plain(json);
                }
                let sealed = b64::decode(&text).filter(|bytes| bytes.len() >= SEALBYTES);
                let opened = sealed.and_then(|bytes| self.key.unseal(&bytes).ok());
                let opened = opened.and_then(|bytes| String::from_utf8(bytes).ok());
                opened.map_or(Value::String(text), |text| format!("{SEALED}{text}").into())
            }
            Value::Array(items) => items.into_iter().map(|item| self.plain(item)).collect(),
            Value::Object(items) => {
                let items = items.into_iter();
                items.map(|(name, item)| (name, self.plain(item))).collect()
            }
            other => other,
        }
    }

    pub fn of(&self, planted: &Planted) -> &str {
        self.values.get(planted).map_or("", String::as_str)
    }

    pub fn env(&self, spec: &Spec) -> BTreeMap<String, String> {
        spec.credentials
            .iter()
            .chain(&spec.settings)
            .map(|var| {
                let value = self.of(&Planted::Fake(var.name.clone()));
                (var.env.clone(), value.to_string())
            })
            .collect()
    }

    /// The part of a value that survives any escaping or cutting.
    pub fn core(value: &str) -> &str {
        let value = value.strip_prefix("https://").unwrap_or(value);
        value.get(..21).unwrap_or(value)
    }

    pub fn planted_in(&self, text: &str) -> Option<&Planted> {
        let hit = |(_, value): &(&Planted, &String)| holds(text, Canaries::core(value));
        self.values.iter().find(hit).map(|(planted, _)| planted)
    }

    pub fn leaked(&self, text: &str) -> bool {
        let mut secret = self.secret.iter();
        secret.any(|planted| {
            let value = self.of(planted);
            text.contains(Canaries::core(value)) || text.contains(&b64::encode(value.as_bytes()))
        })
    }

    /// `text` with every value turned back into its placeholder.
    pub fn hide(&self, text: &str) -> String {
        let mut out = text.to_string();
        for (planted, value) in &self.values {
            let name = planted.placeholder();
            for form in [
                value.clone(),
                escaped(&escaped(value)),
                escaped(value),
                encode_segment(value),
                b64::encode(value.as_bytes()),
                Canaries::core(value).to_string(),
            ] {
                out = out.replace(&form, &name);
            }
        }
        out
    }

    pub fn render(&self, template: &Template, escape: impl Fn(&str) -> String) -> String {
        let rendered = template.render(str::to_string, |name| {
            let (planted, form) = Planted::parse(name).ok_or(())?;
            let value = planted.first().map_or("", |planted| self.of(planted));
            Ok::<_, ()>(match form {
                Form::Text => escape(value),
                Form::Json => escape(&escape(value)),
                Form::Base64 => b64::encode(value.as_bytes()),
                Form::Sealed => escape(&format!("{SEALED}{value}")),
                Form::ObjectBase64 => {
                    let object = planted
                        .iter()
                        .map(|p| (p.key().to_string(), self.of(p).into()));
                    let object = Value::Object(object.collect());
                    b64::encode(object.to_string().as_bytes())
                }
            })
        });
        rendered.unwrap_or_default()
    }
}

/// `text` as it is written inside a JSON string.
pub fn escaped(text: &str) -> String {
    let quoted = Value::from(text).to_string();
    quoted[1..quoted.len() - 1].to_string()
}

/// Whether `text` has `core` in it, as it is or in base64.
pub fn holds(text: &str, core: &str) -> bool {
    let decoded = || b64::decode(text).and_then(|bytes| String::from_utf8(bytes).ok());
    text.contains(core) || decoded().is_some_and(|text| text.contains(core))
}
