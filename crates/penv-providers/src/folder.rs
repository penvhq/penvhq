use crate::provider::Words;
use crate::reader::is_word;
use crate::spec::{FILE, Spec};

/// One vendor's files, as text. Reading them from disk is the caller's work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folder {
    pub slug: String,
    /// Path inside the folder, with `/`, and the file's text.
    pub files: Vec<(String, String)>,
}

pub struct BuiltIn {
    pub slug: &'static str,
    pub files: &'static [(&'static str, &'static str)],
}

/// Generated from `providers/`, in name order.
pub const BUILT_IN: &[BuiltIn] = &include!(concat!(env!("OUT_DIR"), "/built_in.rs"));

impl BuiltIn {
    pub fn folder(&self) -> Folder {
        Folder {
            slug: self.slug.to_string(),
            files: self
                .files
                .iter()
                .map(|(path, text)| (path.to_string(), text.to_string()))
                .collect(),
        }
    }
}

impl Folder {
    pub fn built_in(slug: &str) -> Option<Folder> {
        let found = BUILT_IN.iter().find(|built_in| built_in.slug == slug)?;
        Some(found.folder())
    }

    pub fn file(&self, path: &str) -> Option<&str> {
        let (_, text) = self.files.iter().find(|(name, _)| name == path)?;
        Some(text)
    }
}

/// What `@penv=` names: a folder's file, and which of its stores.
#[derive(Debug)]
pub struct Chosen {
    pub spec: Spec,
    /// The `Name` of the stores. `None`: the ones without a Name.
    pub name: Option<String>,
}

/// A built-in provider by its word: `doppler`, or `cloudflare.workers`.
pub fn find(provider: &str) -> Result<Chosen, Words> {
    let folders: Vec<_> = BUILT_IN.iter().map(BuiltIn::folder).collect();
    find_in(&folders, provider)
}

/// The same among these folders. The first of a name wins.
pub fn find_in(folders: &[Folder], provider: &str) -> Result<Chosen, Words> {
    let refusal = |code, message: String, fix: String| Words { code, message, fix };
    let (slug, name) = match provider.split_once('.') {
        Some((slug, name)) => (slug, Some(name)),
        None => (provider, None),
    };
    let load = |folder: &Folder| {
        let text = folder.file(FILE).unwrap_or_default();
        Spec::parse(&folder.slug, text).ok()
    };
    let words = |spec: &Spec| -> Vec<String> {
        let names = spec.names().into_iter();
        names.map(|name| spec.provider(name)).collect()
    };
    let Some(folder) = folders.iter().find(|folder| folder.slug == slug) else {
        let all: Vec<_> = folders.iter().filter_map(load).collect();
        let all: Vec<_> = all.iter().flat_map(words).collect();
        return Err(refusal(
            "unknown_provider",
            format!(
                "penv has no provider named {}.",
                penv_cloud::error::printable(slug)
            ),
            format!("Use one of: {}.", all.join(", ")),
        ));
    };
    let Some(spec) = load(folder) else {
        return Err(refusal(
            "provider_invalid",
            format!("The definition of {slug} does not load."),
            format!("Run penv provider test {slug}."),
        ));
    };
    if spec.names().contains(&name) {
        let name = name.map(str::to_string);
        return Ok(Chosen { spec, name });
    }
    let message = match name {
        Some(name) => {
            let name = penv_cloud::error::printable(name);
            format!("{} has nothing named {name}.", spec.title)
        }
        None => format!(
            "{} is several stores, and {slug} alone does not say which.",
            spec.title
        ),
    };
    let fix = format!("Use one of: {}.", words(&spec).join(", "));
    Err(refusal("unknown_provider", message, fix))
}

/// Why a folder may not have this name, if it may not.
pub fn bad_name(slug: &str) -> Option<&'static str> {
    if !is_word(slug) {
        Some("A folder's name is lowercase letters, digits and dashes, a letter first, at most 32.")
    } else if slug.starts_with("penv") {
        Some("A name that starts with penv is penv.cloud's.")
    } else {
        None
    }
}

/// The files `new` writes: the common shape, which fails until it is filled in.
pub fn scaffold(slug: &str) -> Folder {
    let env = slug.replace('-', "_").to_ascii_uppercase();
    let provider = format!(
        r#"Title = "{slug}"
Url = "https://api.example.com"
Headers = {{ Authorization = "Bearer {{{{ token }}}}" }}

[Credential]
token = "{env}_TOKEN"

[[Read]]
Request = "GET /v1/secrets?project={{{{ project }}}}&environment={{{{ environment }}}}"
VariablesAt = "/secrets/*"
NextPage = "none"
"#
    );
    let request = "GET /v1/secrets?project=api&environment=production";
    let read = format!(
        r#"Source = "TODO: the vendor docs page with this response, or assumed"

[[Exchange]]
Request = "{request}"
Headers = {{ authorization = "Bearer {{{{ fake.token }}}}" }}
Status = 200
Response = '''
{{"secrets": {{"DATABASE_URL": "{{{{ fake.DATABASE_URL }}}}"}}}}'''

[Expect]
Values = ["DATABASE_URL"]
"#
    );
    let refusal = |status: u16, outcome: &str| {
        format!(
            r#"Source = "TODO: the vendor docs page with this response, or assumed"

[[Exchange]]
Request = "{request}"
Status = {status}
Response = '{{}}'

[Expect]
Outcome = "{outcome}"
"#
        )
    };
    let files = [
        ("provider.toml", provider),
        ("cases/read.toml", read),
        ("cases/auth_refused.toml", refusal(401, "auth")),
        ("cases/env_refused.toml", refusal(403, "denied")),
        ("cases/unknown_address.toml", refusal(404, "not_found")),
    ];
    Folder {
        slug: slug.to_string(),
        files: files.map(|(path, text)| (path.to_string(), text)).into(),
    }
}
