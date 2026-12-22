use std::collections::BTreeMap;

use penv_cloud::api::checked_base_url;
use penv_cloud::sha256_hex;
use serde_json::{Map, Number, Value};
use toml::de::{DeTable, DeValue};

use crate::diagnostic::{Diagnostic, Position};
use crate::pointer::Pointer;
use crate::provider::Kind;
use crate::reader::{Node, Reader};
use crate::sigv4;
use crate::template::{Part, Template};

pub const FILE: &str = "provider.toml";
pub const ADDRESS: [&str; 3] = ["org", "project", "environment"];

const TOP: &[&str] = &[
    "slug",
    "name",
    "url",
    "headers",
    "sign",
    "credential",
    "setting",
    "read",
    "errors",
];
const READ: &[&str] = &[
    "request", "body", "capture", "each", "item", "after", "keys", "name", "value", "hidden",
    "decode", "prefix", "blob", "next", "partial",
];
/// The name a `[[read]]` after `each` calls its match by.
pub const ITEM: &str = "item";
const NEXT: &str = "Write next = \"none\" when one answer holds everything, or next = { token = \"/nextToken\", query = \"pageToken\" }, with body in place of query when the token goes in the body.";

/// What one `[[read]]` is for, which decides the fields it takes.
#[derive(Clone, Copy, PartialEq)]
enum Role {
    /// Finds one id.
    Capture,
    /// Lists what the last one asks for, one request each.
    Each,
    /// The last: every key in one list.
    Keys,
    /// The last, after `each`: one key.
    Item,
}

impl Role {
    fn takes(self) -> &'static [&'static str] {
        match self {
            Role::Capture => &["request", "body", "capture"],
            Role::Each => &[
                "request", "body", "each", "item", "after", "next", "partial",
            ],
            Role::Keys => &[
                "request", "body", "keys", "name", "value", "hidden", "decode", "prefix", "blob",
                "next", "partial",
            ],
            Role::Item => &[
                "request", "body", "value", "hidden", "decode", "prefix", "blob", "partial",
            ],
        }
    }

    fn what(self) -> &'static str {
        match self {
            Role::Capture => "A [[read]] that finds an id",
            Role::Each => "A [[read]] with each",
            Role::Keys => "The last [[read]]",
            Role::Item => "A [[read]] after each, which reads one key,",
        }
    }
}

/// What the transport or the signer writes.
const RESERVED_HEADERS: [&str; 5] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "proxy-authorization",
];

/// One `provider.toml`, checked. Everything the engine needs, and no behaviour.
#[derive(Debug, Clone)]
pub struct Spec {
    pub slug: String,
    pub name: String,
    pub url: Template,
    pub headers: Vec<(String, Template)>,
    /// The service the AWS signer signs for.
    pub sign: Option<String>,
    pub credentials: Vec<Var>,
    pub settings: Vec<Var>,
    pub reads: Vec<Read>,
    pub error_code: Option<Pointer>,
    pub errors: BTreeMap<String, Kind>,
    /// Of the file's text, so a changed definition is another provider.
    pub digest: String,
    marks: BTreeMap<String, Position>,
}

/// A value penv takes from the environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Var {
    pub name: String,
    pub env: String,
    pub optional: bool,
    pub default: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Read {
    pub method: &'static str,
    pub target: Template,
    pub body: Option<Body>,
    /// `None`: one answer holds everything.
    pub next: Option<Page>,
    pub partial: Option<Pointer>,
    pub each: Option<Pointer>,
    pub item: Option<Pointer>,
    pub after: Option<String>,
    pub keys: Option<Pointer>,
    pub name: Option<Pointer>,
    pub value: Option<Pointer>,
    pub hidden: Option<Pointer>,
    pub base64: bool,
    pub capture: Vec<(String, Pointer)>,
    pub prefix: Option<Template>,
    pub blob: Option<Template>,
}

/// Where an answer holds the next page's token, and where the next request takes it.
#[derive(Debug, Clone)]
pub struct Page {
    pub token: Pointer,
    pub into: Carry,
}

#[derive(Debug, Clone)]
pub enum Carry {
    Body(String),
    Query(String),
}

#[derive(Debug, Clone)]
pub enum Body {
    Text(Template),
    Plain(Value),
    List(Vec<Body>),
    Map(Vec<(String, Body)>),
}

impl Body {
    pub fn render<E>(&self, name: &mut dyn FnMut(&str) -> Result<String, E>) -> Result<Value, E> {
        Ok(match self {
            Body::Text(text) => Value::String(text.render(str::to_string, &mut *name)?),
            Body::Plain(value) => value.clone(),
            Body::List(items) => {
                let items: Result<Vec<_>, E> = items.iter().map(|i| i.render(name)).collect();
                Value::Array(items?)
            }
            Body::Map(items) => {
                let mut map = Map::new();
                for (key, item) in items {
                    map.insert(key.clone(), item.render(name)?);
                }
                Value::Object(map)
            }
        })
    }

    pub fn templates(&self) -> Vec<&Template> {
        match self {
            Body::Text(text) => vec![text],
            Body::Plain(_) => Vec::new(),
            Body::List(items) => items.iter().flat_map(Body::templates).collect(),
            Body::Map(items) => items.iter().flat_map(|(_, i)| i.templates()).collect(),
        }
    }
}

impl Spec {
    /// Every problem at once, each with its line.
    pub fn parse(slug: &str, text: &str) -> Result<Spec, Vec<Diagnostic>> {
        let mut loader = Loader {
            reader: Reader::new(FILE, text),
            marks: BTreeMap::new(),
        };
        let spec = loader.reader.root().and_then(|root| {
            let spec = loader.spec(&root, slug)?;
            loader.names(&spec);
            Some(spec)
        });
        let mut found = loader.reader.found;
        found.sort_by_key(|d| (d.at.line, d.at.column));
        match spec {
            Some(spec) if found.is_empty() => Ok(Spec {
                marks: loader.marks,
                ..spec
            }),
            _ => Err(found),
        }
    }

    /// Where a field is written; a field that is absent is at its table.
    pub fn position(&self, field: &str) -> Position {
        let mut field = field;
        loop {
            if let Some(at) = self.marks.get(field) {
                return *at;
            }
            match field.rfind('.') {
                Some(dot) => field = &field[..dot],
                None => return Position::START,
            }
        }
    }

    /// Derived from the sections present. The grammar has only `[[read]]`.
    pub fn capabilities(&self) -> &'static [&'static str] {
        &["read"]
    }

    /// The first request, body, prefix or blob that has the placeholder, as written.
    pub fn use_of(&self, name: &str) -> Option<String> {
        self.reads.iter().find_map(|read| {
            let body = read.body.iter().flat_map(Body::templates);
            [&read.target]
                .into_iter()
                .chain(body)
                .chain(&read.prefix)
                .chain(&read.blob)
                .find(|template| template.names().any(|n| n == name))
                .map(|template| template.source())
        })
    }

    pub fn uses(&self, name: &str) -> bool {
        self.use_of(name).is_some()
            || (self.headers.iter()).any(|(_, value)| value.names().any(|n| n == name))
    }

    /// Whether this part of the address always reaches the read. A header an
    /// unset optional setting would leave out does not count.
    fn steers(&self, part: &str) -> bool {
        let optional = |name: &str| self.vars().any(|v| v.optional && v.name == name);
        self.use_of(part).is_some()
            || self
                .headers
                .iter()
                .any(|(_, value)| value.names().any(|n| n == part) && !value.names().any(optional))
    }

    pub fn vars(&self) -> impl Iterator<Item = &Var> {
        self.credentials.iter().chain(&self.settings)
    }

    pub fn url_setting(&self) -> Option<&str> {
        match self.url.parts() {
            [Part::Name(name)] => Some(name),
            _ => None,
        }
    }
}

struct Loader<'a> {
    reader: Reader<'a>,
    marks: BTreeMap<String, Position>,
}

impl<'a> Loader<'a> {
    fn mark(&mut self, field: impl Into<String>, node: &Node) {
        let at = self.reader.at(&node.span());
        self.marks.insert(field.into(), at);
    }

    fn mark_all(&mut self, table: &DeTable, prefix: &str) {
        for (key, _) in table {
            let at = self.reader.at(&key.span());
            self.marks.insert(format!("{prefix}{}", key.get_ref()), at);
        }
    }

    fn spec(&mut self, root: &DeTable<'a>, folder: &str) -> Option<Spec> {
        let top = Position::START;
        self.reader.known(root, "provider.toml", TOP);
        self.mark_all(root, "");

        let slug = self
            .reader
            .required(root, "slug", top, "Write slug = \"<folder name>\".");
        if let Some(slug) = &slug {
            self.slug(slug, folder, &root["slug"]);
        }
        let name = self.reader.required(
            root,
            "name",
            top,
            "Write the vendor's name, as people say it.",
        );

        let url = match root.get("url") {
            Some(node) => self.url(node),
            None => {
                self.reader.missing(
                    top,
                    "url",
                    "Write url = \"https://api.vendor.com\", or \"{{ addr }}\" with [setting.addr] when each customer has a host.",
                );
                None
            }
        };
        let sign = root.get("sign").and_then(|node| self.sign(node, root));
        let headers = root
            .get("headers")
            .map(|node| self.headers(node, sign.is_some()))
            .unwrap_or_default();
        let credentials = self.vars(root, "credential");
        let settings = self.vars(root, "setting");
        for setting in &settings {
            let env = &setting.env;
            if ["TOKEN", "SECRET", "PASSWORD", "KEY"]
                .iter()
                .any(|word| env.ends_with(word))
            {
                let at = self.marks[&format!("setting.{}", setting.name)];
                self.reader.report(
                    at,
                    "credential_placement",
                    format!("{env} looks like a credential, and a setting may travel in a URL."),
                    format!("Declare it as [credential.{}].", setting.name),
                );
            }
        }
        if !root.contains_key("credential") {
            self.reader.missing(
                top,
                "credential",
                "Add [credential.token] with env = \"VENDOR_TOKEN\".",
            );
        }
        self.shared_env(&credentials, &settings);
        let reads = self.reads(root);
        let (error_code, errors) = self.errors(root);
        let url = url?;
        self.defaults(root, &url, sign.is_some(), &settings);
        Some(Spec {
            slug: slug?,
            name: name?,
            url,
            digest: sha256_hex(self.reader.text.as_bytes()),
            headers,
            sign,
            credentials,
            settings,
            reads,
            error_code,
            errors,
            marks: BTreeMap::new(),
        })
    }

    /// One variable cannot be both secret and safe to put in a URL.
    fn shared_env(&mut self, credentials: &[Var], settings: &[Var]) {
        let mut seen: BTreeMap<&str, String> = BTreeMap::new();
        for (section, vars) in [("credential", credentials), ("setting", settings)] {
            for var in vars {
                let field = format!("{section}.{}", var.name);
                if let Some(other) = seen.insert(&var.env, field.clone()) {
                    let at = self.position(&field);
                    self.reader.report(
                        at,
                        "field_invalid",
                        format!("{field} and {other} both read {}.", var.env),
                        "Declare each variable once: under [credential.x] if it is secret.",
                    );
                }
            }
        }
    }

    /// A default obeys the rules its variable would.
    fn defaults(&mut self, root: &DeTable, url: &Template, signed: bool, settings: &[Var]) {
        for var in settings {
            let Some(value) = &var.default else { continue };
            let whole = matches!(url.parts(), [Part::Name(name)] if *name == var.name);
            let label = url.names().any(|n| n == var.name) || (signed && var.name == "region");
            let (good, fix) = if whole {
                let good = value.starts_with("https://") && plain_url(value).is_some();
                (
                    good,
                    "Write https://api.vendor.com, with nothing after the path.",
                )
            } else if label {
                (
                    is_label(value),
                    "Write one part of a host name, such as us-east-1.",
                )
            } else {
                (!value.chars().any(char::is_control), "Write plain text.")
            };
            if !good {
                let node = &root["setting"].get_ref()[var.name.as_str()].get_ref()["default"];
                self.reader
                    .invalid(node, "default is not a value this setting may have.", fix);
            }
        }
    }

    fn slug(&mut self, slug: &str, folder: &str, node: &Node) {
        let shaped = slug.starts_with(|c: char| c.is_ascii_lowercase())
            && slug
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if !shaped || slug.starts_with("penv") {
            self.reader.invalid(
                node,
                "slug is not lowercase letters, digits and dashes, or starts with penv.",
                "Write a slug such as acme-vault.",
            );
        } else if slug != folder {
            self.reader.invalid(
                node,
                "slug is not the folder's name.",
                format!("Write slug = \"{folder}\", or rename the folder."),
            );
        }
    }

    /// Either one setting, or https with settings only as whole labels in front
    /// of a fixed suffix: the file, never the address, picks who gets a credential.
    fn url(&mut self, node: &Node) -> Option<Template> {
        let url = self.reader.template(node, "url")?;
        if let [Part::Name(_)] = url.parts() {
            return Some(url);
        }
        let mut shown = String::new();
        let mut good = true;
        for (i, part) in url.parts().iter().enumerate() {
            match part {
                Part::Text(text) => shown.push_str(text),
                Part::Name(_) => {
                    let after = match url.parts().get(i + 1) {
                        Some(Part::Text(text)) => text.split('/').next().unwrap_or_default(),
                        _ => "",
                    };
                    let last = i + 2 >= url.parts().len();
                    good &= shown.ends_with("://") || shown.ends_with('.');
                    good &= shown.matches('/').count() == 2;
                    good &= after.starts_with('.');
                    good &= !last || after.matches('.').count() >= 2;
                    shown.push('x');
                }
            }
        }
        good &= shown.starts_with("https://")
            && !shown.contains(['?', '#', '\\', ' '])
            && checked_base_url(&shown).is_ok();
        if !good {
            self.reader.invalid(
                node,
                "url is not https with a fixed host.",
                "Write https://api.vendor.com, https://{{ region }}.vendor.com, or \"{{ addr }}\" alone.",
            );
        }
        good.then_some(url)
    }

    fn sign(&mut self, node: &Node<'a>, root: &DeTable) -> Option<String> {
        let table = self.reader.table(node, "sign")?;
        self.reader.known(table, "sign", &["scheme", "service"]);
        let at = self.reader.at(&node.span());
        let fix = "Write sign = { scheme = \"aws-sigv4\", service = \"secretsmanager\" }.";
        let scheme = self.reader.required(table, "scheme", at, fix)?;
        if scheme != "aws-sigv4" {
            self.reader.invalid(
                &table["scheme"],
                "scheme is not a signer penv has.",
                "Use aws-sigv4, the only one. Another needs Rust in penv: stop and report it.",
            );
            return None;
        }
        for (section, name) in [
            ("credential", "access_key_id"),
            ("credential", "secret_access_key"),
            ("setting", "region"),
        ] {
            let has = root
                .get(section)
                .and_then(|node| node.get_ref().as_table())
                .is_some_and(|table| table.contains_key(name));
            if !has {
                self.reader.missing(
                    at,
                    &format!("{section}.{name}"),
                    &format!("aws-sigv4 reads it. Add [{section}.{name}] with its env."),
                );
            }
        }
        self.reader.required(table, "service", at, fix)
    }

    fn headers(&mut self, node: &Node<'a>, signed: bool) -> Vec<(String, Template)> {
        let Some(table) = self.reader.table(node, "headers") else {
            return Vec::new();
        };
        self.mark_all(table, "headers.");
        let mut out = Vec::new();
        for (key, node) in table {
            let name = key.get_ref().to_string();
            let lower = name.to_ascii_lowercase();
            if out
                .iter()
                .any(|(n, _): &(String, _)| n.eq_ignore_ascii_case(&name))
            {
                self.reader.invalid(
                    node,
                    format!("{name} is written twice: a header's name has no case."),
                    "Keep one.",
                );
                continue;
            }
            let owned = signed && sigv4::OWNED.contains(&lower.as_str());
            let shaped = !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
            if !shaped || owned || RESERVED_HEADERS.contains(&lower.as_str()) {
                self.reader.invalid(
                    node,
                    format!("{name} is not a header a provider sets."),
                    "Remove it: penv or the signer writes it.",
                );
                continue;
            }
            if let Some(value) = self.reader.template(node, &name) {
                let secret = ["authorization", "token", "secret", "api-key"];
                if value.names().next().is_none() && secret.iter().any(|word| lower.contains(word))
                {
                    let at = self.reader.at(&node.span());
                    self.reader.report(
                        at,
                        "credential_placement",
                        format!(
                            "{name} holds a literal, and a credential is never written in a file."
                        ),
                        "Declare [credential.token] and write {{ token }} here.",
                    );
                }
                out.push((name, value));
            }
        }
        out
    }

    fn vars(&mut self, root: &DeTable<'a>, section: &str) -> Vec<Var> {
        let Some(table) = root
            .get(section)
            .and_then(|node| self.reader.table(node, section))
        else {
            return Vec::new();
        };
        self.mark_all(table, &format!("{section}."));
        let mut out = Vec::new();
        for (key, node) in table {
            let name = key.get_ref().to_string();
            let what = format!("{section}.{name}");
            let at = self.reader.at(&key.span());
            if !is_name(&name) {
                self.reader.report(
                    at,
                    "field_invalid",
                    format!("{what} is not a name a placeholder can use."),
                    "Use lowercase letters, digits and _, and not org, project, environment or item.",
                );
            }
            let Some(table) = self.reader.table(node, &what) else {
                continue;
            };
            let fields: &[&str] = match section {
                "setting" => &["env", "optional", "default"],
                _ => &["env", "optional"],
            };
            self.reader.known(table, &what, fields);
            let optional = match table.get("optional").map(|n| (n, n.get_ref().as_bool())) {
                None => false,
                Some((_, Some(optional))) => optional,
                Some((node, None)) => {
                    self.reader
                        .invalid(node, "optional is not true or false.", "Write true.");
                    false
                }
            };
            let default = table.get("default").filter(|_| section == "setting");
            let default = default.and_then(|node| {
                let value = self.reader.string(node, "default")?;
                self.reader.literal(node, "default", &value);
                if optional {
                    self.reader.invalid(
                        node,
                        "A setting with a default is never missing.",
                        "Remove optional, or default.",
                    );
                }
                Some(value)
            });
            let env = self
                .reader
                .required(table, "env", at, "Write env = \"VENDOR_TOKEN\".");
            let Some(env) = env else { continue };
            if !env.starts_with(|c: char| c.is_ascii_uppercase())
                || !env
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            {
                self.reader.invalid(
                    &table["env"],
                    "env is not the name of an environment variable.",
                    "Write the name in capitals, never its value.",
                );
                continue;
            }
            out.push(Var {
                name,
                env,
                optional,
                default,
            });
        }
        out
    }

    fn reads(&mut self, root: &DeTable<'a>) -> Vec<Read> {
        let filled = |node: &&Node| node.get_ref().as_array().is_none_or(|a| !a.is_empty());
        let Some(node) = root.get("read").filter(filled) else {
            self.reader.missing(
                Position::START,
                "[[read]]",
                "Add [[read]] with request = \"GET /path\" and keys = \"/pointer/*\".",
            );
            return Vec::new();
        };
        let Some(steps) = node.get_ref().as_array() else {
            self.reader.invalid(
                node,
                "read is one table.",
                "Write [[read]], twice bracketed.",
            );
            return Vec::new();
        };
        let has = |i: usize, field: &str| {
            let table = steps.get(i).and_then(|node| node.get_ref().as_table());
            table.is_some_and(|table| table.contains_key(field))
        };
        let mut out = Vec::new();
        for (i, node) in steps.iter().enumerate() {
            let Some(table) = self.reader.table(node, "read") else {
                continue;
            };
            self.mark(format!("read.{i}"), node);
            self.mark_all(table, &format!("read.{i}."));
            self.reader.known(table, "[[read]]", READ);
            let role = match (i + 1 == steps.len(), i > 0 && has(i - 1, "each")) {
                (true, true) => Role::Item,
                (true, false) => Role::Keys,
                _ if table.contains_key("each") => Role::Each,
                _ => Role::Capture,
            };
            if role == Role::Each && i + 2 != steps.len() {
                self.reader.invalid(
                    &table["each"],
                    "each is followed by exactly one [[read]].",
                    "Put it on the [[read]] before the last.",
                );
            }
            out.extend(self.read(table, self.reader.at(&node.span()), role));
        }
        out
    }

    fn read(&mut self, table: &DeTable<'a>, at: Position, role: Role) -> Option<Read> {
        let request = match table.get("request") {
            Some(node) => self.reader.template(node, "request").and_then(|request| {
                let split = split_method(&request);
                if split.is_none() {
                    self.reader.invalid(
                        node,
                        "request is not GET or POST and a path.",
                        "Write \"GET /v1/path?query={{ project }}\". The host is url's.",
                    );
                }
                split
            }),
            None => {
                self.reader
                    .missing(at, "request", "Write request = \"GET /path\".");
                None
            }
        };
        let body = table.get("body").and_then(|node| self.body(node));

        for field in READ.iter().filter(|field| !role.takes().contains(field)) {
            if let Some(node) = table.get(*field) {
                self.reader.invalid(
                    node,
                    format!("{} does not take {field}.", role.what()),
                    format!("It takes: {}.", role.takes().join(", ")),
                );
            }
        }
        let needs: &[(&str, &str)] = match role {
            Role::Capture => &[(
                "capture",
                "A [[read]] before the last finds an id, capture = { vault = \"/*/id\" }, or lists what to read one by one, each = \"/secrets/*\".",
            )],
            Role::Each => &[("next", NEXT)],
            Role::Keys => &[
                (
                    "keys",
                    "The last [[read]] names what holds the values: keys = \"/secrets/*\".",
                ),
                ("next", NEXT),
            ],
            Role::Item => &[(
                "value",
                "Point at the one value in the answer: value = \"/payload/data\".",
            )],
        };
        for (field, fix) in needs {
            if !table.contains_key(*field) {
                self.reader.missing(at, field, fix);
            }
        }

        let keys = self.pointer(table, "keys", true);
        let each = self.pointer(table, "each", true);
        for (field, pointer) in [("keys", &keys), ("each", &each)] {
            if pointer.as_ref().is_some_and(|p| !p.ends_in_star()) {
                self.reader.invalid(
                    &table[field],
                    format!("{field} names one place, not every entry in it."),
                    "End it in /*, as in /secrets/*.",
                );
            }
        }
        let capture = table
            .get("capture")
            .map(|node| self.captures(node))
            .unwrap_or_default();
        let base64 = match table.get("decode").map(|n| (n, n.get_ref().as_str())) {
            None => false,
            Some((_, Some("base64"))) => true,
            Some((node, _)) => {
                self.reader.invalid(
                    node,
                    "decode is not an encoding penv has.",
                    "Write decode = \"base64\", the only one.",
                );
                false
            }
        };
        let after = table
            .get("after")
            .and_then(|node| self.reader.string(node, "after"));
        let (method, target) = request?;
        let next = table
            .get("next")
            .and_then(|node| self.next(node, &target, body.as_ref()));
        Some(Read {
            method,
            target,
            next,
            partial: self.pointer(table, "partial", true),
            each,
            item: self.pointer(table, "item", false),
            after,
            keys,
            name: self.pointer(table, "name", false),
            value: self.pointer(table, "value", false),
            hidden: self.pointer(table, "hidden", false),
            base64,
            capture,
            prefix: self.template(table, "prefix"),
            blob: self.template(table, "blob"),
            body,
        })
    }

    fn next(&mut self, node: &Node<'a>, target: &Template, body: Option<&Body>) -> Option<Page> {
        if node.get_ref().as_str() == Some("none") {
            return None;
        }
        let Some(table) = node.get_ref().as_table() else {
            self.reader
                .invalid(node, "next does not say how the list pages.", NEXT);
            return None;
        };
        self.reader
            .known(table, "next", &["token", "body", "query"]);
        let token = self.pointer(table, "token", false);
        let into = match (table.get("body"), table.get("query")) {
            (Some(into), None) => {
                if !matches!(body, Some(Body::Map(_))) {
                    self.reader.invalid(
                        into,
                        "next puts the token in a body, and this request has none.",
                        "Add body, or write query.",
                    );
                }
                Carry::Body(self.reader.string(into, "body")?)
            }
            (None, Some(into)) => {
                let name = self.reader.string(into, "query")?;
                let source = target.source();
                let query = source.split_once('?').map_or("", |(_, query)| query);
                let mut names = query.split('&').filter_map(|pair| pair.split('=').next());
                if names.any(|n| n == name) {
                    self.reader.invalid(
                        into,
                        "The request already has this query parameter.",
                        "Remove it from request: the first page is asked for without a token.",
                    );
                }
                Carry::Query(name)
            }
            _ => {
                self.reader
                    .invalid(node, "next wants token, and either body or query.", NEXT);
                return None;
            }
        };
        if token.is_none() && !table.contains_key("token") {
            self.reader.invalid(node, "next has no token.", NEXT);
        }
        Some(Page {
            token: token?,
            into,
        })
    }

    fn template(&mut self, table: &DeTable, field: &str) -> Option<Template> {
        self.reader.template(table.get(field)?, field)
    }

    fn pointer(&mut self, table: &DeTable, field: &str, stars: bool) -> Option<Pointer> {
        let node = table.get(field)?;
        let pointer = self.reader.pointer(node, field)?;
        if pointer.has_star() && !stars {
            self.reader.invalid(
                node,
                format!("{field} points at one place and takes no *."),
                format!("Write {field} = \"/member\"."),
            );
        }
        Some(pointer)
    }

    fn captures(&mut self, node: &Node<'a>) -> Vec<(String, Pointer)> {
        let Some(table) = self.reader.table(node, "capture") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (key, node) in table {
            let name = key.get_ref().to_string();
            if !is_name(&name) {
                self.reader.invalid(
                    node,
                    format!("{name} is not a name a placeholder can use."),
                    "Use lowercase letters, digits and _, and not org, project, environment or item.",
                );
            }
            if let Some(pointer) = self.reader.pointer(node, &name) {
                out.push((name, pointer));
            }
        }
        out
    }

    fn body(&mut self, node: &Node<'a>) -> Option<Body> {
        Some(match node.get_ref() {
            DeValue::String(text) if text.is_empty() => Body::Plain(Value::String(String::new())),
            DeValue::String(_) => Body::Text(self.reader.template(node, "body")?),
            DeValue::Boolean(b) => Body::Plain(Value::Bool(*b)),
            DeValue::Integer(i) => {
                let number = i64::from_str_radix(i.as_str(), i.radix()).ok();
                Body::Plain(Value::Number(self.number(node, number.map(Number::from))?))
            }
            DeValue::Float(f) => {
                let number = f.as_str().parse().ok().and_then(Number::from_f64);
                Body::Plain(Value::Number(self.number(node, number)?))
            }
            DeValue::Array(items) => {
                Body::List(items.iter().map(|i| self.body(i)).collect::<Option<_>>()?)
            }
            DeValue::Table(table) => Body::Map(
                table
                    .iter()
                    .map(|(key, node)| Some((key.get_ref().to_string(), self.body(node)?)))
                    .collect::<Option<_>>()?,
            ),
            DeValue::Datetime(_) => {
                self.number(node, None)?;
                return None;
            }
        })
    }

    fn number(&mut self, node: &Node, number: Option<Number>) -> Option<Number> {
        if number.is_none() {
            self.reader
                .invalid(node, "This value has no JSON form.", "Write a string.");
        }
        number
    }

    fn errors(&mut self, root: &DeTable<'a>) -> (Option<Pointer>, BTreeMap<String, Kind>) {
        let mut errors = BTreeMap::new();
        let Some(node) = root.get("errors") else {
            return (None, errors);
        };
        let Some(table) = self.reader.table(node, "errors") else {
            return (None, errors);
        };
        self.mark_all(table, "errors.");
        let code = self.pointer(table, "code", false);
        if code.is_none() && !table.contains_key("code") {
            let at = self.marks["errors"];
            self.reader.missing(
                at,
                "code",
                "Say where the vendor's error code is: code = \"/error/code\".",
            );
        }
        for (key, node) in table {
            let vendor = key.get_ref().to_string();
            if vendor == "code" {
                continue;
            }
            match node.get_ref().as_str().and_then(Kind::outcome) {
                Some(kind) if kind != Kind::InvalidResponse => {
                    errors.insert(vendor, kind);
                }
                _ => self.reader.invalid(
                    node,
                    format!("{vendor} does not map to an outcome."),
                    format!("Use one of: {}.", outcomes(&Kind::OUTCOMES[..5])),
                ),
            }
        }
        (code, errors)
    }

    /// Every placeholder names something, in a place that may hold it.
    fn names(&mut self, spec: &Spec) {
        let mut used: Vec<String> = Vec::new();
        let mut known: BTreeMap<&str, Name> = ADDRESS.map(|a| (a, Name::Address)).into();
        let vars = [
            ("credential", &spec.credentials),
            ("setting", &spec.settings),
        ];
        for (section, vars) in vars {
            for var in vars {
                let name = if section == "credential" {
                    Name::Credential
                } else {
                    Name::Setting(var.optional)
                };
                if known.insert(&var.name, name).is_some() {
                    self.taken(&format!("{section}.{}", var.name), &var.name);
                }
            }
        }

        for name in spec.url.names() {
            used.push(name.to_string());
            self.placed("url", name, known.get(name), Place::Url);
        }
        for (header, value) in &spec.headers {
            for name in value.names() {
                used.push(name.to_string());
                self.placed(
                    &format!("headers.{header}"),
                    name,
                    known.get(name),
                    Place::Header,
                );
            }
        }
        for (i, read) in spec.reads.iter().enumerate() {
            let body = read.body.iter().flat_map(Body::templates);
            let fields = [
                ("request", vec![&read.target]),
                ("body", body.collect()),
                ("prefix", read.prefix.iter().collect()),
                ("blob", read.blob.iter().collect()),
            ];
            for (field, templates) in fields {
                for name in templates.into_iter().flat_map(Template::names) {
                    used.push(name.to_string());
                    // An item is matched against prefix and blob before it is asked for.
                    let early = name == ITEM && ["prefix", "blob"].contains(&field);
                    let is = known.get(name).filter(|_| !early);
                    let field = format!("read.{i}.{field}");
                    self.placed(&field, name, is, Place::Request);
                }
            }
            for (name, _) in &read.capture {
                if known.insert(name, Name::Capture).is_some() {
                    self.taken(&format!("read.{i}.capture"), name);
                }
            }
            if read.each.is_some() {
                known.insert(ITEM, Name::Capture);
            }
        }

        for (i, read) in spec.reads.iter().enumerate() {
            if read.each.is_some() && !used.iter().any(|name| name == ITEM) {
                let at = self.position(&format!("read.{i}.each"));
                self.reader.report(
                    at,
                    "unknown_name",
                    "The [[read]] after each does not use {{ item }}.",
                    "Put {{ item }} in its request.",
                );
            }
        }
        // A misspelt {{ project }} is reported once, as what it is.
        let typo = self.reader.found.iter().any(|d| d.code == "unknown_name");
        for part in ["project", "environment"] {
            if !typo && !spec.reads.is_empty() && !spec.steers(part) {
                let at = self.position("read.0");
                self.reader.report(
                    at,
                    "unknown_name",
                    format!(
                        "Nothing uses {{{{ {part} }}}}, so every {part} would read the same keys."
                    ),
                    format!("Put {{{{ {part} }}}} in request, body, prefix or blob."),
                );
            }
        }

        if spec.sign.is_some() {
            let signer = [
                "access_key_id",
                "secret_access_key",
                "session_token",
                "region",
            ];
            used.extend(signer.map(str::to_string));
        }
        for (section, vars) in vars {
            for var in vars.iter().filter(|var| !used.contains(&var.name)) {
                let at = self.position(&format!("{section}.{}", var.name));
                self.reader.report(
                    at,
                    "unknown_name",
                    format!("{section}.{} is declared and never used.", var.name),
                    format!("Write {{{{ {} }}}} where it goes, or remove it.", var.name),
                );
            }
        }
    }

    fn position(&self, field: &str) -> Position {
        self.marks.get(field).copied().unwrap_or(Position::START)
    }

    fn taken(&mut self, field: &str, name: &str) {
        let at = self.position(field);
        self.reader.report(
            at,
            "field_invalid",
            format!("{name} is already the name of something else."),
            "Give it another name.",
        );
    }

    fn placed(&mut self, field: &str, name: &str, is: Option<&Name>, place: Place) {
        let at = self.position(field);
        let mut report = |code, message: String, fix: &str| {
            self.reader.report(at, code, message, fix);
        };
        match (is, place) {
            (None, _) => report(
                "unknown_name",
                format!("{{{{ {name} }}}} names nothing here."),
                "Use org, project, environment, a [credential.x], a [setting.x], or a name an earlier [[read]] captured.",
            ),
            (Some(Name::Credential), Place::Url | Place::Request) => report(
                "credential_placement",
                format!("{field} uses the credential {{{{ {name} }}}}."),
                "A credential travels only in headers. Move it there.",
            ),
            (Some(Name::Address), Place::Url) => report(
                "field_invalid",
                format!("url uses {{{{ {name} }}}}, which a repository chooses."),
                "Only a [setting.x] may choose the host.",
            ),
            (Some(Name::Setting(true)), Place::Url | Place::Request) => report(
                "field_invalid",
                format!("{field} needs {{{{ {name} }}}}, which is optional."),
                "Remove optional: only a header can be left out.",
            ),
            _ => {}
        }
    }
}

enum Name {
    Address,
    Credential,
    Setting(bool),
    Capture,
}

#[derive(Clone, Copy)]
enum Place {
    Url,
    Header,
    Request,
}

pub fn outcomes(kinds: &[Kind]) -> String {
    kinds
        .iter()
        .map(|k| k.word())
        .collect::<Vec<_>>()
        .join(", ")
}

/// `GET /path` as the method and the target after it.
fn split_method(request: &Template) -> Option<(&'static str, Template)> {
    let [Part::Text(first), rest @ ..] = request.parts() else {
        return None;
    };
    let (method, path) = first.split_once(' ')?;
    let method = ["GET", "POST"].into_iter().find(|m| *m == method)?;
    if !path.starts_with('/') || path.starts_with("//") {
        return None;
    }
    let mut parts = vec![Part::Text(path.to_string())];
    parts.extend_from_slice(rest);
    Some((method, Template::from(parts)))
}

fn is_name(name: &str) -> bool {
    !ADDRESS.contains(&name)
        && name != ITEM
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// One DNS label: a setting never reaches past the suffix the file fixes.
pub fn is_label(value: &str) -> bool {
    (1..=63).contains(&value.len())
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A root a credential may go to, without its last slash.
pub fn plain_url(url: &str) -> Option<String> {
    let odd = |c: char| c.is_whitespace() || c.is_control() || "?#\\".contains(c);
    // The error quotes the URL, so it is dropped.
    (!url.contains(odd)).then(|| checked_base_url(url).ok())?
}
