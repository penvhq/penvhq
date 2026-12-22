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

/// The files `new` writes: the common shape, which fails until it is filled in.
pub fn scaffold(slug: &str) -> Folder {
    let env = slug.replace('-', "_").to_ascii_uppercase();
    let provider = format!(
        r#"slug = "{slug}"
name = "{slug}"
url = "https://api.example.com"
headers = {{ Authorization = "Bearer {{{{ token }}}}" }}

[credential.token]
env = "{env}_TOKEN"

[[read]]
request = "GET /v1/secrets?project={{{{ project }}}}&environment={{{{ environment }}}}"
keys = "/secrets/*"
next = "none"
"#
    );
    let request = "GET /v1/secrets?project=api&environment=production";
    let read = format!(
        r#"source = "TODO: the vendor docs page with this response, or assumed"

[[exchange]]
request = "{request}"
headers = {{ authorization = "Bearer {{{{ fake.token }}}}" }}
status = 200
response = '''
{{"secrets": {{"DATABASE_URL": "{{{{ fake.DATABASE_URL }}}}"}}}}'''

[expect]
values = ["DATABASE_URL"]
"#
    );
    let refusal = |status: u16, outcome: &str| {
        format!(
            r#"source = "TODO: the vendor docs page with this response, or assumed"

[[exchange]]
request = "{request}"
status = {status}
response = '{{}}'

[expect]
outcome = "{outcome}"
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
