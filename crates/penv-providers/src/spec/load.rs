//! A `provider.toml` as text to a [`Spec`]: the top of the file and its stores.

use std::collections::{BTreeMap, BTreeSet};

use penv_cloud::api::checked_base_url;
use penv_cloud::error::is_format;
use penv_cloud::sha256_hex;
use toml::de::DeTable;

use super::rules::same_call;
use super::step::{Block, Each, READ, UNSET, WRITE};
use super::{Call, FILE, OnlyIf, Read, Runs, Spec, Step, Store, StoreType, Var, Write};
use crate::diagnostic::{Diagnostic, Position};
use crate::pointer::Pointer;
use crate::provider::Kind;
use crate::reader::{Node, Reader, is_word};
use crate::sigv4;
use crate::template::{Part, Template};

const TOP: &[&str] = &[
    "Title",
    "Url",
    "Headers",
    "SignWith",
    "ErrorCodeAt",
    "Credential",
    "Setting",
    "Errors",
    "Store",
    "Read",
    "Write",
    "Unset",
];
const STORE: &[&str] = &["Name", "Type", "Read", "Write", "Unset"];
const STEPS: [&str; 3] = ["Read", "Write", "Unset"];

/// What `{{ }}` always means: no credential, setting or capture takes one.
pub const FILLED: [&str; 11] = [
    "org",
    "project",
    "environment",
    "name",
    "value",
    "document",
    "version",
    "public_key",
    "request_id",
    "next_page",
    "null",
];

/// What the transport or the signer writes.
const RESERVED_HEADERS: [&str; 5] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "proxy-authorization",
];

pub fn load(folder: &str, text: &str) -> Result<Spec, Vec<Diagnostic>> {
    let mut loader = Loader {
        reader: Reader::new(FILE, text),
        marks: BTreeMap::new(),
        signed: false,
    };
    let spec = loader.reader.root().and_then(|root| {
        let spec = loader.spec(&root, folder)?;
        loader.rules(&spec);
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

pub struct Loader<'a> {
    pub reader: Reader<'a>,
    pub marks: BTreeMap<String, Position>,
    pub signed: bool,
}

impl<'a> Loader<'a> {
    fn mark_all(&mut self, table: &DeTable, prefix: &str) {
        for (key, _) in table {
            let at = self.reader.at(&key.span());
            self.marks.insert(format!("{prefix}{}", key.get_ref()), at);
        }
    }

    pub fn position(&self, field: &str) -> Position {
        self.marks.get(field).copied().unwrap_or(Position::START)
    }

    fn spec(&mut self, root: &DeTable<'a>, folder: &str) -> Option<Spec> {
        let top = Position::START;
        self.mark_all(root, "");
        for word in ["Name", "Type"] {
            if let Some(node) = root.get(word) {
                self.reader.invalid(
                    node,
                    format!("{word} belongs in a [[Store]]."),
                    "Move it into [[Store]], with the steps as [[Store.Read]].",
                );
            }
        }
        let mut known = TOP.to_vec();
        known.extend(
            ["Name", "Type"]
                .iter()
                .filter(|word| root.contains_key(**word)),
        );
        self.reader.known(root, "provider.toml", &known);

        let title = self.reader.required(
            root,
            "Title",
            top,
            "Write the vendor's name, as people say it.",
        );
        if let (Some(title), Some(node)) = (&title, root.get("Title"))
            && title.chars().any(unseen)
        {
            self.reader.invalid(
                node,
                "Title has a line break or a character nobody sees.",
                "Write the vendor's name in plain letters: penv shows it when it asks for a yes.",
            );
        }
        let program = runs_a_program(root);
        let url = match root.get("Url") {
            Some(node) if !program => self.url(node),
            None if !program => {
                self.reader.missing(
                    top,
                    "Url",
                    "Write Url = \"https://api.vendor.com\", or \"{{ addr }}\" with addr under [Setting] when each customer has a host.",
                );
                None
            }
            _ => None,
        };
        if program {
            for word in ["Url", "Headers", "SignWith", "ErrorCodeAt"] {
                if let Some(node) = root.get(word) {
                    self.reader.invalid(
                        node,
                        format!("A file with Run does not take {word}."),
                        "The program keeps the host and the credential. Remove this.",
                    );
                }
            }
        }
        let sign = root.get("SignWith").and_then(|node| self.sign(node, root));
        self.signed = root.contains_key("SignWith");
        let headers = match root.get("Headers") {
            Some(node) => self.headers(node, self.signed, "Headers."),
            None => Vec::new(),
        };
        let credentials = self.vars(root, "Credential");
        let settings = self.vars(root, "Setting");
        for setting in &settings {
            let env = &setting.env;
            if is_secret(env) {
                let at = self.position(&format!("Setting.{}", setting.name));
                self.reader.report(
                    at,
                    "credential_placement",
                    format!("{env} looks like a credential, and a setting may travel in a URL."),
                    format!("Declare {} under [Credential].", setting.name),
                );
            }
        }
        if credentials.is_empty() && !root.contains_key("Credential") {
            self.reader.missing(
                top,
                "[Credential]",
                "Add [Credential] with token = \"VENDOR_TOKEN\".",
            );
        }
        self.shared_env(&credentials, &settings);
        if program {
            self.program_env(credentials.iter().chain(&settings));
        }
        let stores = self.stores(root);
        let error_code = self.pointer(root, "ErrorCodeAt", false);
        let errors = self.errors(root, program);
        self.defaults(root, url.as_ref(), self.signed, &settings);
        if url.is_none() && !program {
            return None;
        }
        Some(Spec {
            folder: folder.to_string(),
            title: title?,
            url,
            digest: sha256_hex(self.reader.text.as_bytes()),
            headers,
            sign,
            credentials,
            settings,
            stores,
            error_code,
            errors,
            marks: BTreeMap::new(),
        })
    }

    /// What the program's own surroundings are made of.
    fn program_env<'v>(&mut self, vars: impl Iterator<Item = &'v Var>) {
        for var in vars {
            let fixed = ["HOME", "PATH", "LANG", "TMPDIR"].contains(&var.env.as_str());
            if fixed || var.env.starts_with("LD_") || var.env.starts_with("DYLD_") {
                let field = ["Credential", "Setting"].map(|s| format!("{s}.{}", var.name));
                let field = field.iter().find(|field| self.marks.contains_key(*field));
                let at = field.map_or(Position::START, |field| self.position(field));
                self.reader.report(
                    at,
                    "field_invalid",
                    format!("{} is penv's to set for a program.", var.env),
                    "Declare only the vendor's own variables.",
                );
            }
        }
    }

    /// One variable cannot be both secret and safe to put in a URL.
    fn shared_env(&mut self, credentials: &[Var], settings: &[Var]) {
        let mut seen: BTreeMap<&str, String> = BTreeMap::new();
        for (section, vars) in [("Credential", credentials), ("Setting", settings)] {
            for var in vars {
                let field = format!("{section}.{}", var.name);
                if let Some(other) = seen.insert(&var.env, field.clone()) {
                    let at = self.position(&field);
                    self.reader.report(
                        at,
                        "field_invalid",
                        format!("{field} and {other} both read {}.", var.env),
                        "Declare each variable once: under [Credential] if it is secret.",
                    );
                }
            }
        }
    }

    /// A default obeys the rules its variable would.
    fn defaults(&mut self, root: &DeTable, url: Option<&Template>, signed: bool, settings: &[Var]) {
        for var in settings {
            let Some(value) = &var.default else { continue };
            let whole =
                matches!(url.map(Template::parts), Some([Part::Name(name)]) if *name == var.name);
            let label =
                url.is_some_and(|url| url.uses(&var.name)) || (signed && var.name == "region");
            let (good, fix) = if whole {
                (
                    plain_url(value).is_some(),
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
                let node = &root["Setting"].get_ref()[var.name.as_str()].get_ref()["Default"];
                self.reader
                    .invalid(node, "Default is not a value this setting may have.", fix);
            }
        }
    }

    /// Either one setting, or https with settings only as whole labels in front
    /// of a fixed domain: the file, never a setting, picks who gets a credential.
    fn url(&mut self, node: &Node) -> Option<Template> {
        let url = self.reader.template(node, "Url")?;
        if let [Part::Name(_)] = url.parts() {
            return Some(url);
        }
        // No host holds this character, so it marks a setting.
        let shown = url.render(str::to_string, |_| Ok::<_, ()>("\0".to_string()));
        let shown = shown.unwrap_or_default();
        let rest = shown.strip_prefix("https://").unwrap_or_default();
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        let good = !url.source().contains('\0')
            && fixed_host(host)
            && !path.contains(['\0', '?', '#', '\\', ' '])
            && checked_base_url(&shown).is_ok();
        if !good {
            self.reader.invalid(
                node,
                "Url is not https with a fixed host.",
                "Write https://api.vendor.com, https://{{ region }}.vendor.com with the vendor's whole domain in the file, or \"{{ addr }}\" alone.",
            );
        }
        good.then_some(url)
    }

    fn sign(&mut self, node: &Node<'a>, root: &DeTable) -> Option<String> {
        let text = self.reader.string(node, "SignWith")?;
        let service = text.strip_prefix("aws-sigv4:").filter(|s| is_label(s));
        if service.is_none() {
            self.reader.invalid(
                node,
                "SignWith is not a signer penv has and the service it signs for.",
                "Write SignWith = \"aws-sigv4:secretsmanager\". Another signer needs Rust in penv: stop and report it.",
            );
        }
        for (section, name) in [
            ("Credential", "access_key_id"),
            ("Credential", "secret_access_key"),
            ("Setting", "region"),
        ] {
            let has = root
                .get(section)
                .and_then(|node| node.get_ref().as_table())
                .is_some_and(|table| table.contains_key(name));
            if !has {
                self.reader.missing(
                    self.reader.at(&node.span()),
                    &format!("{section}.{name}"),
                    &format!(
                        "aws-sigv4 reads it. Add {name} under [{section}], with its variable."
                    ),
                );
            }
        }
        service.map(str::to_string)
    }

    pub fn headers(
        &mut self,
        node: &Node<'a>,
        signed: bool,
        prefix: &str,
    ) -> Vec<(String, Template)> {
        let Some(table) = self.reader.table(node, "Headers") else {
            return Vec::new();
        };
        self.mark_all(table, prefix);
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
                        "Declare token under [Credential] and write {{ token }} here.",
                    );
                }
                out.push((name, value));
            }
        }
        out
    }

    /// `x = "ENV_NAME"`, or `x = { Env = "ENV_NAME", Optional = true }`.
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
                    "Use lowercase letters, digits and _, and not a name penv fills.",
                );
            }
            let (env, optional, default) = match node.get_ref().as_table() {
                None => (Some(node), false, None),
                Some(table) => {
                    let fields: &[&str] = match section {
                        "Setting" => &["Env", "Optional", "Default"],
                        _ => &["Env", "Optional"],
                    };
                    self.reader.known(table, &what, fields);
                    if !table.contains_key("Env") {
                        self.reader
                            .missing(at, "Env", "Write Env = \"VENDOR_TOKEN\".");
                    }
                    let optional = self.optional(table);
                    let default = table.get("Default").filter(|_| section == "Setting");
                    let default = default.and_then(|node| {
                        let value = self.reader.string(node, "Default")?;
                        self.reader.literal(node, "Default", &value);
                        if optional {
                            self.reader.invalid(
                                node,
                                "A setting with a Default is never missing.",
                                "Remove Optional, or Default.",
                            );
                        }
                        Some(value)
                    });
                    (table.get("Env"), optional, default)
                }
            };
            let Some(node) = env else { continue };
            let Some(env) = self.reader.string(node, &what) else {
                continue;
            };
            if !env.starts_with(|c: char| c.is_ascii_uppercase())
                || !env
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            {
                self.reader.invalid(
                    node,
                    format!("{what} is not the name of an environment variable."),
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

    fn optional(&mut self, table: &DeTable) -> bool {
        let Some(node) = table.get("Optional") else {
            return false;
        };
        let optional = node.get_ref().as_bool();
        if optional.is_none() {
            self.reader
                .invalid(node, "Optional is not true or false.", "Write true.");
        }
        optional.unwrap_or_default()
    }

    /// Every `[[Store]]`, or the bare steps as one unnamed store of secrets.
    fn stores(&mut self, root: &DeTable<'a>) -> Vec<Store> {
        let Some(node) = root.get("Store") else {
            let store = self.store(root, "", Position::START, None, StoreType::Secrets);
            return vec![store];
        };
        if let Some(word) = STEPS.iter().find(|word| root.contains_key(**word)) {
            self.reader.invalid(
                &root[*word],
                format!("[[{word}]] stands beside [[Store]]."),
                format!("Write [[Store.{word}]] inside the store it belongs to."),
            );
        }
        let items = self.steps(node, "Store");
        if items.is_empty() {
            self.reader.invalid(
                node,
                "Store is an empty list.",
                "Add [[Store]] with Type and [[Store.Read]], or remove it.",
            );
        }
        let mut out: Vec<Store> = Vec::new();
        for (i, (table, at)) in items.into_iter().enumerate() {
            let prefix = format!("Store.{i}.");
            self.marks.insert(format!("Store.{i}"), at);
            self.mark_all(table, &prefix);
            self.reader.known(table, "[[Store]]", STORE);
            let kind = match table.get("Type").map(|n| (n, n.get_ref().as_str())) {
                Some((_, Some("secrets"))) => StoreType::Secrets,
                Some((_, Some("variables"))) => StoreType::Variables,
                Some((node, _)) => {
                    self.reader.invalid(
                        node,
                        "Type is not \"secrets\" or \"variables\".",
                        "Write secrets when the vendor hides them, variables when anyone may read them.",
                    );
                    StoreType::Secrets
                }
                None => {
                    self.reader.missing(
                        at,
                        "Type",
                        "Write Type = \"secrets\" or Type = \"variables\".",
                    );
                    StoreType::Secrets
                }
            };
            let name = table.get("Name").and_then(|node| {
                let name = node.get_ref().as_str().unwrap_or_default().to_string();
                if !is_word(&name) {
                    self.reader.invalid(
                        node,
                        "Name is not a word of a-z, 0-9 and -, a letter first, at most 32.",
                        "Write the product, as in Name = \"workers\".",
                    );
                    return None;
                }
                Some(name)
            });
            if out.iter().any(|s| s.name == name && s.kind == kind) {
                let named = match &name {
                    Some(name) => format!("named {name}"),
                    None => "without a Name".to_string(),
                };
                self.reader.report(
                    at,
                    "field_invalid",
                    format!("This is a second store of {} {named}.", kind.word()),
                    "Give another product its own Name, or change Type.",
                );
            }
            out.push(self.store(table, &prefix, at, name, kind));
        }
        for i in 0..out.len() {
            out[i].place = (0..i).find(|j| same_place(&out[*j], &out[i])).unwrap_or(i);
        }
        out
    }

    fn store(
        &mut self,
        table: &DeTable<'a>,
        prefix: &str,
        at: Position,
        name: Option<String>,
        kind: StoreType,
    ) -> Store {
        let mut each: Each = Each::from(["name".to_string()]);
        let mut reads: Vec<Read> = Vec::new();
        let mut listed = false;
        for (i, table, at) in self.blocks(table, prefix, "Read", READ) {
            let field = format!("{prefix}Read.{i}");
            let Some(read) = self.read(table, at, field, &each, listed) else {
                listed |= table.contains_key("VariablesAt");
                continue;
            };
            if read.variables_at.is_some() || read.step.runs == Runs::PerVariable {
                let captured = read.step.capture.iter().map(|(name, _)| name.clone());
                each.extend(captured);
            }
            listed |= read.variables_at.is_some();
            reads.push(read);
        }
        if !table.contains_key("Read") {
            let place = if prefix.is_empty() {
                "[[Read]]"
            } else {
                "[[Store.Read]]"
            };
            self.reader.missing(
                at,
                place,
                "Add it with Request = \"GET /path\" and VariablesAt = \"/pointer/*\".",
            );
        }
        let mut writes: Vec<Write> = Vec::new();
        for (i, table, at) in self.blocks(table, prefix, "Write", WRITE) {
            let field = format!("{prefix}Write.{i}");
            writes.extend(self.write(table, at, field, &each));
        }
        let mut unsets: Vec<Step> = Vec::new();
        for (i, table, at) in self.blocks(table, prefix, "Unset", UNSET) {
            let field = format!("{prefix}Unset.{i}");
            unsets.extend(self.step(table, at, field, Block::Unset, &each, false));
        }
        each.remove("name");
        self.reads_fit(&reads, at);
        self.writes_fit(&writes, &each);
        self.unsets_fit(&unsets, &writes);
        Store {
            name,
            kind,
            place: 0,
            reads,
            writes,
            unsets,
        }
    }

    fn blocks<'n>(
        &mut self,
        table: &'n DeTable<'a>,
        prefix: &str,
        word: &str,
        fields: &[&str],
    ) -> Vec<(usize, &'n DeTable<'a>, Position)> {
        let Some(node) = table.get(word) else {
            return Vec::new();
        };
        let place = if prefix.is_empty() {
            format!("[[{word}]]")
        } else {
            format!("[[Store.{word}]]")
        };
        let items = self.steps(node, word);
        if items.is_empty() {
            self.reader.invalid(
                node,
                format!("{word} is an empty list."),
                format!("Write {place}, or remove it."),
            );
        }
        let mut out = Vec::new();
        for (i, (table, at)) in items.into_iter().enumerate() {
            let field = format!("{prefix}{word}.{i}");
            self.marks.insert(field.clone(), at);
            self.mark_all(table, &format!("{field}."));
            let mut known = fields.to_vec();
            // Said in its own words, not as an unknown field.
            if table.contains_key("Run") {
                known.push("Run");
            }
            self.reader.known(table, &place, &known);
            out.push((i, table, at));
        }
        out
    }

    /// The tables of `[[word]]`.
    fn steps<'n>(&mut self, node: &'n Node<'a>, word: &str) -> Vec<(&'n DeTable<'a>, Position)> {
        let Some(items) = node.get_ref().as_array() else {
            self.reader.invalid(
                node,
                format!("{word} is one table."),
                format!("Write [[{word}]], twice bracketed."),
            );
            return Vec::new();
        };
        let mut out = Vec::new();
        for item in items.iter() {
            if let Some(table) = self.reader.table(item, word) {
                out.push((table, self.reader.at(&item.span())));
            }
        }
        out
    }

    /// One Read lists the variables, one may ask for each, and that is the last.
    fn reads_fit(&mut self, reads: &[Read], store: Position) {
        let lists: Vec<_> = reads.iter().filter(|r| r.variables_at.is_some()).collect();
        let each = |read: &&Read| read.step.runs == Runs::PerVariable;
        if let Some(second) = lists.get(1) {
            let at = self.position(&second.step.field);
            self.reader.report(
                at,
                "field_invalid",
                "A second Read lists variables.",
                "One Read has VariablesAt. Put another list in a [[Store]] of its own.",
            );
        }
        if lists.is_empty() && !reads.is_empty() && !reads.iter().any(|r| each(&r)) {
            let gives = reads.iter().any(|read| !read.is_check());
            self.reader.report(
                store,
                "field_missing",
                if gives {
                    "No Read lists the variables."
                } else {
                    "Every Read is a check, and none gives a variable."
                },
                "Add VariablesAt = \"/pointer/*\" to the last [[Read]].",
            );
        }
        if let Some(i) = reads.iter().position(|r| each(&r))
            && let Some(after) = reads.get(i + 1)
        {
            let at = self.position(&after.step.field);
            self.reader.report(
                at,
                "field_invalid",
                "A Read follows the one that asks once per variable.",
                "Put that one last.",
            );
        }
        let Some(list) = lists.first() else { return };
        let one = reads.iter().find(each);
        let later = one.filter(|read| read.value_at.is_some());
        if let Some(read) = later
            && list.value_at.is_some()
        {
            let at = self.position(&format!("{}.ValueAt", read.step.field));
            self.reader.report(
                at,
                "field_invalid",
                "Two Reads say where the value is.",
                "Remove ValueAt from the Read that lists the variables, or this whole Read.",
            );
        }
        if let (Some(read), Some(_)) = (later, &list.json_in)
            && read.step.asks_with(&Each::from(["name".to_string()]))
        {
            let at = self.position(&format!("{}.JsonVariablesIn", list.step.field));
            self.reader.report(
                at,
                "field_invalid",
                "The entry JsonVariablesIn names is no variable, so {{ name }} has nothing to ask for it with.",
                "Capture the entry's id beside VariablesAt, and use that in the next Read.",
            );
        }
        // The list may hold the value that the later Read is asked for, and the
        // other way round.
        let values = reads.iter().filter_map(Read::value_pointer);
        let values: Vec<Pointer> = values.cloned().collect();
        for read in reads {
            let listing = read.variables_at.is_some();
            if !listing && !each(&read) {
                continue;
            }
            let mut values = values.clone();
            // The entry itself is the value, unless a later Read gives it.
            if listing && read.value_at.is_none() && later.is_none() {
                values.push(Pointer::default());
            }
            for (name, pointer) in &read.step.capture {
                if values.iter().any(|value| pointer.touches(value)) {
                    self.holds_a_value(&read.step, name, "ValueAt");
                }
            }
        }
        self.first_table(list);
    }

    pub fn holds_a_value(&mut self, step: &Step, name: &str, place: &str) {
        let at = self.position(&format!("{}.Capture", step.field));
        self.reader.report(
            at,
            "value_placement",
            format!(
                "Capture {name} is at, above or inside {place}, and a value must never reach a URL."
            ),
            "Point it at the vendor's id.",
        );
    }

    /// The first table of a ranked KeepIf is this environment's own entry.
    fn first_table(&mut self, list: &Read) {
        let Some(keep) = list.step.keep_if.as_ref().filter(|keep| keep.ranked) else {
            return;
        };
        let own = |table: &super::Table| {
            let mut wants = table.iter();
            wants.any(|(_, want)| matches!(want, super::Want::Text(t) if t.uses("environment")))
        };
        let asked = list
            .step
            .asks_with(&Each::from(["environment".to_string()]));
        if !asked && !keep.tables.first().is_some_and(own) {
            let at = self.position(&format!("{}.KeepIf", list.step.field));
            self.reader.report(
                at,
                "field_invalid",
                "The first table of KeepIf does not name this environment.",
                "Put this environment's own entry first, with {{ environment }}. Shared ones follow.",
            );
        }
    }

    fn writes_fit(&mut self, writes: &[Write], each: &BTreeSet<String>) {
        let captured = |word: &str, writes: &[Write]| {
            let mut all = writes.iter().flat_map(|write| &write.step.capture);
            all.any(|(name, _)| name == word)
        };
        let documents = captured("document", writes);
        let sends =
            |write: &Write, word: &str| write.step.asks_with(&BTreeSet::from([word.to_string()]));
        if let Some(write) = writes.first()
            && !writes
                .iter()
                .any(|w| sends(w, "value") || sends(w, "document"))
        {
            let at = self.position(&write.step.field);
            self.reader.report(
                at,
                "field_invalid",
                "No Write sends {{ value }} or {{ document }}, so none would store anything.",
                "Put it in the Body of the Write that stores it.",
            );
        }
        for (i, write) in writes.iter().enumerate() {
            let field = &write.step.field;
            if documents && write.step.runs != Runs::Once {
                let at = self.position(field);
                self.reader.report(
                    at,
                    "field_invalid",
                    "These steps write one document, and this one asks once per variable.",
                    "Remove it: the document holds every variable.",
                );
            }
            // A POST may only create, so a new document has no version to check.
            let creates = write.only_if == Some(OnlyIf::DocumentMissing) && write.step.posts();
            // As aws-sm: the copy stored under {{ request_id }} is made current by the
            // same Request, which names that copy and the version it replaces.
            let made_current = |later: &Write| {
                (later.only_if.is_none() || later.only_if == write.only_if)
                    && same_call(&later.step, &write.step)
                    && write.step.sends("request_id")
                    && later.step.sends("request_id")
                    && later.step.sends("version")
            };
            let checked = write.step.sends("version") || writes[i + 1..].iter().any(made_current);
            if sends(write, "document") && !creates && !checked {
                let at = self.position(field);
                self.reader.report(
                    at,
                    "field_missing",
                    "This Write replaces the document and does not send {{ version }}, so a key somebody else just wrote would be lost.",
                    "Send {{ version }} in it, where the vendor checks it. Only a POST with OnlyIf = \"document_missing\" goes without.",
                );
            }
            self.names_a_variable(&write.step);
            let captures = |word: &str| write.step.capture.iter().any(|(name, _)| name == word);
            if captures("document") != captures("version") {
                let at = self.position(&format!("{field}.Capture"));
                self.reader.report(
                    at,
                    "field_invalid",
                    "Capture has one of document and version without the other.",
                    "Capture both: without a version penv cannot see that somebody else wrote.",
                );
            }
            if let Some(only_if) = write.only_if {
                let of_document =
                    matches!(only_if, OnlyIf::DocumentMissing | OnlyIf::DocumentExists);
                if of_document != documents {
                    let at = self.position(&format!("{field}.OnlyIf"));
                    let (message, fix) = if documents {
                        (
                            "These steps write one document, and OnlyIf asks about a variable.",
                            "Use document_missing or document_exists.",
                        )
                    } else {
                        (
                            "No Write captures document, and OnlyIf asks about one.",
                            "Use variable_missing or variable_exists.",
                        )
                    };
                    self.reader.report(at, "field_invalid", message, fix);
                }
            }
            if write.step.asks_with(each) && write.only_if != Some(OnlyIf::VariableExists) {
                let at = self.position(field);
                self.reader.report(
                    at,
                    "field_invalid",
                    "This Write uses an id each variable has, and a new variable has none.",
                    "Add OnlyIf = \"variable_exists\", and a Write with \"variable_missing\" for new ones.",
                );
            }
            if write.sealed && !(captured("public_key", &writes[..i]) && sends(write, "value")) {
                let at = self.position(&format!("{field}.EncryptWith"));
                self.reader.report(
                    at,
                    "field_invalid",
                    "EncryptWith needs {{ value }} in Body, and a Write before it that captures public_key.",
                    "Add [[Write]] with the key's GET and Capture = { public_key = \"/key\" }.",
                );
            }
            if write.refuse.is_some() && !(sends(write, "value") || sends(write, "document")) {
                let at = self.position(&format!("{field}.RefuseValuesWith"));
                self.reader.report(
                    at,
                    "field_invalid",
                    "RefuseValuesWith is on a Write that sends no value.",
                    "Move it to the one with {{ value }}.",
                );
            }
        }
    }

    fn unsets_fit(&mut self, unsets: &[Step], writes: &[Write]) {
        let mut captures = writes.iter().flat_map(|write| &write.step.capture);
        let document = captures.any(|(name, _)| name == "document");
        let Some(first) = unsets.first() else { return };
        let at = self.position(&first.field);
        if document {
            self.reader.report(
                at,
                "field_invalid",
                "The Writes of this store send one document, and an Unset beside them never runs.",
                "Remove it: penv takes a key out of the document and writes it back.",
            );
            return;
        }
        for step in unsets {
            self.names_a_variable(step);
            // One good step does not cover for another that takes out the rest.
            if step.runs == Runs::Once && !step.looks_up() && !step.deletes() {
                let at = self.position(&step.field);
                self.reader.report(
                    at,
                    "field_invalid",
                    "This Unset does not say which variable, so all of them could go.",
                    "Put {{ name }}, or an id captured beside VariablesAt, in its Request or Body.",
                );
            }
        }
        if unsets.iter().all(Step::looks_up) {
            self.reader.report(
                at,
                "field_invalid",
                "Every Unset only looks something up, so none takes a variable out.",
                "Add the one that does, with {{ name }} in its Request or Body.",
            );
        }
    }

    /// What every step that changes something holds to.
    fn names_a_variable(&mut self, step: &Step) {
        if step.deletes() && step.runs == Runs::Once {
            let at = self.position(&step.field);
            self.reader.report(
                at,
                "field_invalid",
                "This DELETE does not say which variable, so all of them could go.",
                "Put {{ name }}, or an id captured beside VariablesAt, in its Request or Body.",
            );
        }
        if step.runs == Runs::Repeats && !step.capture.is_empty() {
            let at = self.position(&format!("{}.Capture", step.field));
            self.reader.report(
                at,
                "field_invalid",
                "Capture is on a step that sends many variables at once, and penv keeps nothing from its answer.",
                "Move it to a step of its own.",
            );
        }
    }

    /// A vendor's error codes, or a program's exit codes.
    fn errors(&mut self, root: &DeTable<'a>, program: bool) -> BTreeMap<String, Kind> {
        let mut errors = BTreeMap::new();
        let Some(node) = root.get("Errors") else {
            return errors;
        };
        let Some(table) = self.reader.table(node, "Errors") else {
            return errors;
        };
        self.mark_all(table, "Errors.");
        if !program && !root.contains_key("ErrorCodeAt") {
            self.reader.missing(
                self.reader.at(&node.span()),
                "ErrorCodeAt",
                "Say where the vendor's error code is, above every table: ErrorCodeAt = \"/error/code\".",
            );
        }
        for (key, node) in table {
            let vendor = key.get_ref().to_string();
            if program && !vendor.parse::<u8>().is_ok_and(|code| code > 0) {
                self.reader.invalid(
                    node,
                    format!("{vendor} is not an exit code."),
                    "Write a number from 1 to 255.",
                );
            }
            match node.get_ref().as_str().and_then(Kind::outcome) {
                Some(kind) if Kind::OUTCOMES[..5].contains(&kind) => {
                    errors.insert(vendor, kind);
                }
                _ => self.reader.invalid(
                    node,
                    format!("{vendor} does not map to an outcome."),
                    format!("Use one of: {}.", outcomes(&Kind::OUTCOMES[..5])),
                ),
            }
        }
        errors
    }
}

/// Whether any Read in the file has `Run`.
fn runs_a_program(root: &DeTable) -> bool {
    let reads = |table: &DeTable| {
        let node = table.get("Read").and_then(|node| node.get_ref().as_array());
        let mut tables = node.into_iter().flat_map(|items| items.iter());
        tables.any(|read| {
            let read = read.get_ref().as_table();
            read.is_some_and(|read| read.contains_key("Run"))
        })
    };
    let stores = root.get("Store").and_then(|node| node.get_ref().as_array());
    let mut stores = stores.into_iter().flat_map(|items| items.iter());
    reads(root) || stores.any(|store| store.get_ref().as_table().is_some_and(reads))
}

/// Two stores of one product that list the same thing with the same request.
fn same_place(a: &Store, b: &Store) -> bool {
    let list = |store: &Store| {
        let read = store.list()?;
        let Call::Http(http) = &read.step.call else {
            return None;
        };
        let at = read.variables_at.clone()?;
        Some((http.clone(), read.step.headers.clone(), at))
    };
    a.name == b.name && list(a).is_some() && list(a) == list(b)
}

/// A name of the file's own: a credential, a setting or a captured id.
pub fn is_name(name: &str) -> bool {
    !FILLED.contains(&name)
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

pub fn outcomes(kinds: &[Kind]) -> String {
    kinds
        .iter()
        .map(|k| k.word())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Whether a variable's name says that it holds a secret.
fn is_secret(env: &str) -> bool {
    const WORDS: [&str; 10] = [
        "TOKEN",
        "SECRET",
        "PASS",
        "PASSWORD",
        "PWD",
        "KEY",
        "AUTH",
        "PAT",
        "DSN",
        "CREDENTIAL",
    ];
    let one = |word: &str| WORDS.contains(&word);
    // APIKEY and GITHUBTOKEN run two words together.
    let ends = ["TOKEN", "SECRET", "PASSWORD", "KEY"];
    ends.iter().any(|word| env.ends_with(word))
        || env
            .split('_')
            .any(|word| one(word) || word.strip_suffix('S').is_some_and(one))
}

/// A character that a prompt would not show, or that would change the line.
fn unseen(c: char) -> bool {
    c.is_control()
        || is_format(c)
        || matches!(
            c,
            '\u{AD}' | '\u{61C}' | '\u{180E}' | '\u{2028}' | '\u{2029}'
        )
        || matches!(c, '\u{FFF9}'..='\u{FFFB}' | '\u{E0000}'..='\u{E007F}')
}

/// Whether the file alone says whose host this is. `\0` stands for a setting: a
/// whole label, with two fixed ones after it at least, or three after one like
/// `co.uk`, where anyone may have the next.
fn fixed_host(host: &str) -> bool {
    let (host, port) = host.split_once(':').unwrap_or((host, "443"));
    let digits = |text: &str| text.bytes().all(|b| b.is_ascii_digit());
    let labels: Vec<&str> = host.split('.').collect();
    if !(digits(port) && port.parse::<u16>().is_ok_and(|port| port > 0))
        || !labels.iter().all(|label| *label == "\0" || is_label(label))
    {
        return false;
    }
    let Some(setting) = labels.iter().rposition(|label| *label == "\0") else {
        return true;
    };
    match &labels[setting + 1..] {
        // A number at the end is the end of an IP address.
        [.., last] if digits(last) => false,
        [second, last] => second.len() > 3 || last.len() > 2,
        fixed => fixed.len() > 2,
    }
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
