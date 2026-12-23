//! Where the binary meets penv.cloud: the client, the keychain, the cache
//! directory, and the one place a `CloudError` becomes an exit code.

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use penv_agent::{Detection, Policy};
use penv_cloud::api::{Address, Api, Bearer};
use penv_cloud::cache::Cache;
use penv_cloud::credential::Obtain;
use penv_cloud::error::CloudError;
use penv_cloud::keychain::{Keyring, NoKeychain, Remembering};
use penv_cloud::provider::{Capability, Provider};
use penv_cloud::{Clock, Keychain, SystemClock, credential};
use penv_schema::{Key, Schema};
use serde_json::Value;

use crate::env::Env;
use crate::error::{CliError, Exit};
use crate::files::SCHEMA_FILE;
use crate::providers::{Choice, Chosen};
use crate::vendor::Vendor;

/// The environment every command reads when nothing else says otherwise.
pub const DEFAULT_ENVIRONMENT: &str = "development";

pub struct Cloud {
    pub api: Api,
    pub provider: &'static Provider,
    pub keychain: Box<dyn Keychain>,
    pub cache_dir: Option<PathBuf>,
    pub now: u64,
    /// What this session may do; exchanges ask for its credential lifetime.
    pub policy: Policy,
    /// The root came from config.toml: environment credentials stay home.
    pub withhold_env: bool,
}

/// Where a command reads from, settled before a client or a credential for
/// either exists: a vendor never sees what proves this host to penv.cloud.
pub enum Opened {
    Cloud(Box<Cloud>),
    Vendor(Box<Vendor>),
}

impl Opened {
    pub fn open(env: &Env, detection: &Detection) -> Result<Opened, CliError> {
        trust(env, detection.is_agent() || crate::agent::flagged())?;
        Ok(match crate::providers::choose(env)? {
            Choice::Penv(chosen) => Opened::Cloud(Box::new(Cloud::at(chosen, env, detection)?)),
            Choice::Vendor(vendor) => Opened::Vendor(vendor),
        })
    }
}

impl Cloud {
    pub fn open(env: &Env, detection: &Detection) -> Result<Cloud, CliError> {
        match Opened::open(env, detection)? {
            Opened::Cloud(cloud) => Ok(*cloud),
            Opened::Vendor(vendor) => Err(vendor.unsupported("this command")),
        }
    }

    fn at(chosen: Chosen, env: &Env, detection: &Detection) -> Result<Cloud, CliError> {
        let policy = Policy::for_(detection, crate::agent::flagged());
        let api = Api::new(&chosen.url)
            .map_err(|e| refuse(e, None))?
            .stamped(detection.name(), detection.session_id.as_deref())
            .lasting(policy.credential_ttl_secs);
        let keychain: Box<dyn Keychain> = match Keyring::open(api.base_url()) {
            Some(keyring) => Box::new(Remembering::new(keyring)),
            None => Box::new(NoKeychain),
        };
        Ok(Cloud {
            provider: chosen.provider,
            cache_dir: penv_cloud::cache_dir(env.as_map()),
            withhold_env: chosen.from_config,
            api,
            keychain,
            now: SystemClock.now(),
            policy,
        })
    }

    /// Refuses, by name, a command the chosen provider does not declare.
    pub fn require(&self, capability: Capability) -> Result<(), CliError> {
        require(self.provider, capability)
    }

    /// The credential this host can prove, whichever kind that turns out to be.
    pub fn bearer(&self, env: &Env, org: Option<&str>) -> Result<Bearer, CliError> {
        self.credential(env, org)?
            .obtain(&self.api, self.now)
            .map_err(|e| refuse(e, None))
    }

    /// Which credential this host would prove itself with, found without
    /// asking the network.
    pub fn credential(
        &self,
        env: &Env,
        org: Option<&str>,
    ) -> Result<Box<dyn Obtain + '_>, CliError> {
        if self.withhold_env {
            // Only what this machine holds for this root: its login or keypair.
            return match credential::resolve_held(self.keychain.as_ref(), self.cache_dir.clone())
            {
                Ok(kind) => Ok(kind),
                Err(penv_cloud::CloudError::NoCredential)
                    if credential::present(env.as_map(), self.keychain.as_ref()) =>
                {
                    Err(CliError::new(
                        "credential_withheld",
                        format!(
                            "{} comes from .penv/config.toml, so penv does not send it PENV_TOKEN, a CI token or an AWS proof.",
                            self.api.base_url()
                        ),
                        format!(
                            "Sign in there with penv login, or set PENV_URL={} to send those credentials on purpose.",
                            self.api.base_url()
                        ),
                    )
                    .with_exit(Exit::NoCredential))
                }
                Err(e) => Err(refuse(e, None)),
            };
        }
        credential::resolve(env.as_map(), self.keychain.as_ref(), org).map_err(|e| refuse(e, None))
    }

    /// The `pcu_` a person's login left behind, and nothing else.
    pub fn user(&self) -> Result<Option<Bearer>, CliError> {
        self.keychain
            .get(penv_cloud::keychain::USER)
            .map(|held| held.filter(|v| !v.is_empty()).map(Bearer::new))
            .map_err(|e| refuse(e, None))
    }

    /// The cache is sealed against the identity of the credential that filled
    /// it, so it opens for that credential and no other.
    pub fn cache(&self, at: &Address, credential: &dyn Obtain) -> Option<Cache> {
        let dir = self.cache_dir.as_deref()?;
        Cache::open(
            dir,
            self.api.base_url(),
            at,
            credential,
            self.keychain.as_ref(),
        )
        .ok()
        .flatten()
    }

    /// Everything this host kept for this server.
    pub fn forget_cache(&self) {
        if let Some(dir) = self.cache_dir.as_deref() {
            penv_cloud::cache::forget(dir, self.api.base_url());
        }
    }
}

/// The environment a person named, or the one they pick from the project's list
/// at a terminal, or development.
pub fn pick_environment(
    cloud: &Cloud,
    bearer: &Bearer,
    schema: &Schema,
    schema_path: &Path,
    flag: Option<&str>,
    env: &Env,
    may_ask: bool,
) -> Result<String, CliError> {
    let dir = schema_path.parent().unwrap_or(Path::new("."));
    if let Some(named) = crate::source::named_environment(flag, env, schema, dir) {
        return Ok(named);
    }
    let fallback = crate::source::DEFAULT_ENVIRONMENT.to_string();
    let (Some(org), Some(project), true) = (&schema.org, &schema.project, may_ask) else {
        return Ok(fallback);
    };
    let names = cloud
        .api
        .projects(bearer, org)
        .map_err(|e| refuse(e, None))?
        .into_iter()
        .find(|p| p.slug.eq_ignore_ascii_case(project))
        .map(|p| p.environments)
        .unwrap_or_default();
    if names.len() < 2 {
        return Ok(names.into_iter().next().unwrap_or(fallback));
    }
    let initial = names.iter().position(|n| *n == fallback);
    match crate::ui::select("Which environment?", &names, initial) {
        Some(picked) => picked.map(|i| names[i].clone()).map_err(cancelled),
        None => Ok(fallback),
    }
}

/// `--env`, else `PENV_ENV`, else `@currentEnv`, else development.
pub fn environment(flag: Option<&str>, env: &Env, schema: &Schema, schema_path: &Path) -> String {
    let dir = schema_path.parent().unwrap_or(Path::new("."));
    crate::source::environment(flag, env, schema, dir)
}

/// The address the schema names. A schema with no header is local, and says so.
pub fn address(schema: &Schema, environment: &str) -> Result<Address, CliError> {
    match schema.address() {
        Some((org, project))
            if !org.is_empty() || crate::providers::vendor_title(schema).is_some() =>
        {
            Ok(Address::new(&org, &project, environment))
        }
        _ => Err(unlinked()),
    }
}

fn unlinked() -> CliError {
    CliError::new(
        "not_cloud",
        format!(
            "{SCHEMA_FILE} is not linked to a cloud project: it has no # @penv=org/project line."
        ),
        "Run penv pull to link it to a project you already have, or penv push to create one from this folder.",
    )
}

/// Give a schema with no header one of the projects this account can see, and
/// write the header. One project is taken; several are asked for at a terminal.
pub fn link(
    cloud: &Cloud,
    bearer: &Bearer,
    schema_path: &Path,
    schema: &mut Schema,
    may_ask: bool,
) -> Result<(), CliError> {
    let spinner = crate::ui::spinner("Looking for your projects");
    let mut found: Vec<String> = Vec::new();
    for org in cloud.api.orgs(bearer).map_err(|e| refuse(e, None))? {
        let projects = cloud
            .api
            .projects(bearer, &org.slug)
            .map_err(|e| refuse(e, None))?;
        found.extend(projects.iter().map(|p| format!("{}/{}", org.slug, p.slug)));
    }
    spinner.stop(&format!("Found {} project(s)", found.len()));

    let chosen = match found.len() {
        0 => {
            return Err(CliError::new(
                "no_project",
                "your account has no cloud project yet.",
                "Run penv push to create one from this folder.",
            ));
        }
        1 => found.remove(0),
        _ if may_ask => ask_project(&found)?,
        _ => {
            return Err(CliError::new(
                "project_required",
                format!(
                    "{SCHEMA_FILE} is not linked, and your account has {} projects: {}.",
                    found.len(),
                    found.join(", ")
                ),
                format!(
                    "Make this the first line of {SCHEMA_FILE}: # @penv=<org>/<project> @schema=1"
                ),
            ));
        }
    };

    let (org, project) = chosen.split_once('/').unwrap_or((&chosen, ""));
    schema.org = Some(org.to_string());
    schema.project = Some(project.to_string());
    let source = crate::files::read_file(schema_path)?;
    crate::files::write_file(schema_path, &penv_schema::set_header(&source, org, project))?;
    note(&format!("linked {SCHEMA_FILE} to {chosen}."));
    Ok(())
}

fn ask_project(found: &[String]) -> Result<String, CliError> {
    if let Some(picked) = crate::ui::select("Which project is this folder?", found, None) {
        return picked.map(|index| found[index].clone()).map_err(cancelled);
    }
    let mut prompt = String::from("Which project is this folder?\n");
    for (index, name) in found.iter().enumerate() {
        prompt.push_str(&format!("  {}. {name}\n", index + 1));
    }
    prompt.push_str("Number: ");
    let answer = crate::prompt::read_line(&prompt)?;
    answer
        .trim()
        .parse::<usize>()
        .ok()
        .and_then(|number| found.get(number.checked_sub(1)?))
        .cloned()
        .ok_or_else(|| {
            CliError::new(
                "unreadable_selection",
                format!(
                    "{} is not one of the {} projects listed.",
                    answer.trim(),
                    found.len()
                ),
                "Run penv pull again and answer with a number such as 1.",
            )
        })
}

/// The per-key schema the cloud stores: what `penv schema --json` emits for
/// that key, minus the name the route already carries.
pub fn key_schema(key: &Key) -> Value {
    let mut json = key.to_json();
    if let Some(object) = json.as_object_mut() {
        object.remove("name");
    }
    json
}

/// Refuse, before anything is sent, every key penv.cloud would refuse: a name
/// or path outside its grammar, a value over 256 KiB, a computed @hosts over
/// 1024 characters. Never shows a value.
pub fn writable(keys: &[penv_cloud::api::CloudKey]) -> Result<(), CliError> {
    use penv_cloud::write::Refusal;
    let refused = penv_cloud::write::check_all(keys);
    let Some(first) = refused.first() else {
        return Ok(());
    };
    let (code, fix) = match first {
        Refusal::TooLarge { .. } => (
            "value_too_large",
            "Store a large file elsewhere and keep its location in the key, then run this again.",
        ),
        Refusal::HostsExpr { .. } => (
            "schema_invalid",
            "Shorten the @hosts expression in .env.schema, or list the hosts by name, then run this again.",
        ),
        Refusal::Name { .. } | Refusal::Path { .. } => (
            "name_invalid",
            "Rename the key in .env.schema and your code: letters, digits, _, . and -, starting with a letter, a digit or _. Then run this again.",
        ),
    };
    let listed: Vec<String> = refused.iter().map(ToString::to_string).collect();
    Err(CliError::new(
        code,
        format!("{}. Nothing was sent.", listed.join("; ")),
        fix,
    )
    .with_exit(Exit::Validation))
}

fn strip_field(keys: &mut [penv_cloud::api::CloudKey], field: &str) -> bool {
    let mut stripped = false;
    for key in keys.iter_mut() {
        if let Some(schema) = key.schema.as_mut().and_then(|s| s.as_object_mut()) {
            stripped |= schema.remove(field).is_some();
        }
    }
    stripped
}

fn refused_schema(result: &Result<impl Sized, penv_cloud::CloudError>) -> bool {
    matches!(result, Err(penv_cloud::CloudError::Api(e)) if e.status == 400 && e.code == "schema_invalid")
}

/// Write every key's schema as written. When penv.cloud answers
/// `400 schema_invalid`, retry without the computed `hostsExpr` (a cloud that
/// stores `hosts` but not yet its computed form), and only if that is refused
/// too, without `hosts` (a cloud that stores neither, docs/Cloud-API.md). The
/// committed .env.schema keeps @hosts either way; the warning names what the
/// cloud copy lacks.
pub fn with_hosts_fallback<T>(
    keys: &mut [penv_cloud::api::CloudKey],
    mut write: impl FnMut(&[penv_cloud::api::CloudKey]) -> Result<T, penv_cloud::CloudError>,
) -> Result<T, penv_cloud::CloudError> {
    let mut result = write(keys);
    if !refused_schema(&result) {
        return result;
    }
    let dropped_expr = strip_field(keys, "hostsExpr");
    if dropped_expr {
        result = write(keys);
        if !refused_schema(&result) {
            if result.is_ok() {
                crate::ui::warn(
                    "penv.cloud does not store a computed @hosts yet, so the cloud copy of the schema lacks each computed @hosts; static @hosts lists were kept, and .env.schema keeps both.",
                );
            }
            return result;
        }
    }
    if !strip_field(keys, "hosts") {
        return result;
    }
    let written = write(keys)?;
    crate::ui::warn(if dropped_expr {
        "penv.cloud does not store @hosts yet, static or computed, so the cloud copy of the schema lacks both; .env.schema keeps them."
    } else {
        "penv.cloud does not store @hosts yet, so the cloud copy of the schema lacks it; .env.schema keeps it."
    });
    Ok(written)
}

/// Why a `penv login` ends, so the fix says it plainly.
const LOGIN_LIFETIME: &str = "A penv login lasts 30 days from its last use and 90 days at most, and ends when you reset your password, sign out everywhere or recover the account.";

/// A login is approved for one workspace or for all of them.
const OTHER_WORKSPACE: &str = "If you signed in with penv login, this login was approved for a different workspace; run penv login again and choose it.";

/// Where a person finds the id a machine login needs.
const WORKSPACE_ID_FIX: &str = "The id is the Organization ID under Settings → Organization in the penv.cloud console; the Connect a Platform snippet already carries it.";

/// One refusal shape for every cloud failure, with the exit code the design
/// publishes for it.
pub fn refuse(error: CloudError, at: Option<&Address>) -> CliError {
    let where_ = at.map(|a| a.to_string()).unwrap_or_default();
    match &error {
        CloudError::NoCredential => CliError::new(
            "no_credential",
            "you are not signed in on this machine.".to_string(),
            "Run penv login. On a server or in CI, set PENV_TOKEN.",
        )
        .with_exit(Exit::NoCredential),

        CloudError::Offline { .. } => CliError::new(
            "offline",
            error.to_string(),
            "Check your internet connection. Offline, penv run works only for development, from a local .env or from values it saved earlier.",
        )
        .with_exit(Exit::NoCredential),

        CloudError::Api(api) => match (api.status, api.code.as_str()) {
            (_, "cloned") => CliError::new(
                "cloned",
                "this machine's identity was used from a second machine, so the server locked it.",
                "Create a new enrolment secret in the console, then run penv machine enroll <secret>.",
            )
            .with_exit(Exit::Auth),
            (_, "dynamic") => CliError::new(
                "dynamic",
                "the cloud generates that key's value on demand, so the CLI cannot write it.",
                "Edit it in the console, or store your own value under a different key name.",
            )
            .with_exit(Exit::Validation),
            (_, "quota_exceeded") => CliError::new(
                "quota_exceeded",
                "your plan allows no more projects.",
                "Delete a project in the console, or upgrade the plan.",
            ),
            (_, "ambiguous") => CliError::new(
                "ambiguous",
                format!("{} matches more than one project or environment.", if where_.is_empty() { "that name" } else { &where_ }),
                "Rename one of them in the console, then run this again.",
            ),
            (_, "project_taken") => CliError::new(
                "project_taken",
                "a project with that name already exists in this workspace.",
                "Pick another name, or point @penv= at the existing project.",
            )
            .with_exit(Exit::Validation),
            (_, "audience_not_workspace_id") => CliError::new(
                "audience_not_workspace_id",
                api.message.clone().unwrap_or_else(|| {
                    "penv.cloud accepts a CI or AWS login only for a workspace named by its id.".to_string()
                }),
                WORKSPACE_ID_FIX,
            )
            .with_exit(Exit::Auth),
            (_, "org_ambiguous") => CliError::new(
                "org_ambiguous",
                "more than one workspace answers to the org in @penv=.",
                "Rename one of the two workspaces in the console so their slugs differ, then run this again.",
            )
            .with_exit(Exit::Auth),
            (_, "undecryptable") => CliError::new(
                "undecryptable",
                format!("the cloud holds a value for {} but cannot decrypt it; the workspace's key may have been revoked or its KMS access removed.", if where_.is_empty() { "this key" } else { &where_ }),
                "Check the workspace's encryption key in the console, or set the value again with penv set.",
            ),
            (409, "redacted") => CliError::new(
                "redacted",
                format!("{} is write-only in penv.cloud, so its values go only to workload identities.", if where_.is_empty() { "that environment" } else { &where_ }),
                format!(
                    "Reveal is not available for a write-only environment. Read it where a workload identity (OIDC, AWS IAM or bound keypair) runs, or set the key for this machine in {}.",
                    at.map(|a| format!(".env.{}.local", a.environment)).unwrap_or_else(|| ".env.<env>.local".to_string())
                ),
            )
            .with_exit(Exit::EnvironmentRefused),
            (_, "name_invalid") => CliError::new(
                "name_invalid",
                match &api.detail {
                    Some(detail) => format!("penv.cloud refused a name: {detail}"),
                    None => "penv.cloud refused a key's name or path.".to_string(),
                },
                format!("A name is letters, digits, _, . and -, starting with a letter, a digit or _, at most {} characters. Rename the key in .env.schema and your code, then run this again.", penv_cloud::write::MAX_NAME),
            )
            .with_exit(Exit::Validation),
            (413, "value_too_large") => CliError::new(
                "value_too_large",
                match &api.detail {
                    Some(detail) => format!("penv.cloud refused a value as too large: {detail}"),
                    None => "penv.cloud refused a value as too large.".to_string(),
                },
                "A value may be at most 256 KiB (262144 bytes of UTF-8). Store a large file elsewhere and keep its location in the key.",
            )
            .with_exit(Exit::Validation),
            (413, code @ ("too_many_keys" | "body_too_large")) => CliError::new(
                if code == "too_many_keys" { "too_many_keys" } else { "body_too_large" },
                format!("penv.cloud refused the request as too large ({code}). penv splits a push into requests of {} keys, so this is a bug in penv.", penv_cloud::write::MAX_BATCH),
                "Report it at https://github.com/penvhq/penvhq/issues with the output of penv --version. Pushing fewer keys at a time works around it.",
            ),
            (409, "machine_change_requires_approval") => CliError::new(
                "machine_change_requires_approval",
                format!(
                    "{} requires a second approver, so a machine credential cannot write, delete or change its schema.{}",
                    if where_.is_empty() { "this environment" } else { &where_ },
                    api.detail.as_ref().map(|d| format!(" penv.cloud says: {d}")).unwrap_or_default()
                ),
                "Make the change as a person in the penv.cloud console, where it becomes a change request.",
            )
            .with_exit(Exit::Auth),
            (_, "exists") => CliError::new(
                "exists",
                "that name is already taken in this project.",
                "Pick another name, or run penv env ls to see the ones in use.",
            )
            .with_exit(Exit::Validation),
            (_, "live_leases") => CliError::new(
                "live_leases",
                "it still has temporary credentials in use, so the server will not delete it yet.",
                "Revoke them in the console, or wait for them to expire, then run this again.",
            ),
            (_, "name_required") => CliError::new(
                "name_required",
                "the name is empty, or has no letters or digits in it.",
                "Use a name such as billing or staging.",
            )
            .with_exit(Exit::Validation),
            (403, "refused") if api.exchange.is_some() => refused_trigger(),
            (401, code) if api.exchange.is_some() => refused_proof(api.exchange, code),
            (503, _) if api.exchange.is_some() => CliError::new(
                "unavailable",
                "penv.cloud could not verify this machine's token right now; penv tried four times.",
                "Wait a minute, then run the job again.",
            )
            .with_exit(Exit::NoCredential),
            (401, "expired") => CliError::new(
                "expired",
                "your login has ended.",
                format!("Run penv login again. {LOGIN_LIFETIME} On a server or in CI, set a fresh PENV_TOKEN."),
            )
            .with_exit(Exit::Auth),
            (401, _) => CliError::new(
                "unauthorized",
                "the server no longer accepts your login or token.",
                format!("Run penv login again. {LOGIN_LIFETIME} If PENV_TOKEN is set, check it is current."),
            )
            .with_exit(Exit::Auth),
            // A workspace's sign-in policy (single sign-on, two-factor) wrote
            // what the person has to do.
            (403, "forbidden") if api.message.is_some() => CliError::new(
                "forbidden",
                api.message.clone().unwrap_or_default(),
                "Do what the message says, then run penv login again.",
            )
            .with_exit(Exit::Auth),
            (403, _) if at.is_none() => CliError::new(
                "forbidden",
                "your account is not allowed to do that. Servers and CI tokens can never create, rename or delete.",
                "Sign in as a person with penv login, or ask an admin for the role in the console.",
            )
            .with_exit(Exit::Auth),
            (403, _) => CliError::new(
                "environment_refused",
                format!("your account has no access to {where_}."),
                "Ask an admin to give you a role on that environment in the console, or pick another with --env <name>.",
            )
            .with_exit(Exit::EnvironmentRefused),
            (404, _) if at.is_none() => CliError::new(
                "not_found",
                "that project or environment does not exist on the server, or is in a workspace this login was not approved for.",
                format!("Run penv project ls to see the names you can reach. {OTHER_WORKSPACE}"),
            ),
            (404, _) => CliError::new(
                "not_found",
                format!("{where_} does not exist on the server, or is in a workspace this login was not approved for."),
                format!("Compare the # @penv=org/project line in .env.schema and the --env name with the console. {OTHER_WORKSPACE}"),
            ),
            (429, _) => CliError::new(
                "rate_limited",
                match api.retry_after {
                    Some(seconds) => format!("too many requests. The server will accept more in {seconds}s."),
                    None => "too many requests.".to_string(),
                },
                "Wait, then run this again.",
            ),
            // The client already tried a server error a second time.
            (status, _) if status >= 500 => CliError::new(
                "server_error",
                format!("the server failed twice with HTTP {status}. The problem is on penv.cloud, not in your project."),
                "Wait a minute, then run this again.",
            ),
            (status, code) => CliError::new(
                "server_refused",
                format!("the server refused the request with HTTP {status} ({code})."),
                "Run penv check to find problems in .env.schema, fix them, then run this again.",
            ),
        },

        CloudError::NotWorkspaceId(slug) => CliError::new(
            "audience_not_workspace_id",
            format!("@penv= names the workspace {slug}, a slug, and a CI or AWS login to penv.cloud needs the workspace id."),
            format!("Replace {slug} in @penv= with the workspace id. {WORKSPACE_ID_FIX}"),
        )
        .with_exit(Exit::Auth),

        CloudError::Keychain(_) => CliError::new(
            "keychain",
            error.to_string(),
            "Unlock your system's password store (Keychain, Credential Manager), or set PENV_TOKEN.",
        ),

        CloudError::Url(_) => CliError::new(
            "bad_url",
            error.to_string(),
            "Set PENV_URL to an https address, or unset it.",
        ),

        CloudError::DotSegment(part) => CliError::new(
            "dot_name",
            error.to_string(),
            format!("Give the {part} a name with a letter or digit in it, in the console and in .env.schema."),
        )
        .with_exit(Exit::Validation),

        _ => CliError::new(
            "cloud_failed",
            error.to_string(),
            "Run this again. If it keeps failing, run penv check to test your setup.",
        ),
    }
}

/// penv.cloud refuses a login from some CI triggers: a `pull_request_target`
/// job, always. GitHub names the trigger in `GITHUB_EVENT_NAME`.
fn refused_trigger() -> CliError {
    let trigger = std::env::var("GITHUB_EVENT_NAME")
        .ok()
        .map(|name| penv_cloud::error::printable(&name))
        .filter(|name| !name.is_empty() && name.len() <= 64);
    CliError::new(
        "refused",
        match trigger {
            Some(name) => format!("penv.cloud refuses a login from a job triggered by {name}."),
            None => "penv.cloud refuses a login from the trigger that started this job.".to_string(),
        },
        "Run the job on push, pull_request or workflow_dispatch; pull_request_target is refused on every login.",
    )
    .with_exit(Exit::Auth)
}

/// A 401 from a machine login: the token or signed request it sent.
fn refused_proof(exchange: Option<penv_cloud::Exchange>, code: &str) -> CliError {
    use penv_cloud::Exchange;
    let what = match exchange {
        Some(Exchange::Aws) => "the signed AWS request",
        Some(Exchange::Keypair) => "this machine's keypair proof",
        _ => "the CI platform's OIDC token",
    };
    if code == "expired" {
        return CliError::new(
            "expired",
            format!("{what} has expired, so penv.cloud would not exchange it."),
            match exchange {
                Some(Exchange::Aws) => "Check this machine's clock and that its AWS credentials are current, then run this again.",
                _ => "Run the job again so the platform mints a fresh token. A token held in PENV_OIDC_TOKEN or ID_TOKEN must be current.",
            },
        )
        .with_exit(Exit::Auth);
    }
    CliError::new(
        "unauthorized",
        format!("penv.cloud does not trust {what}: no trust configured for this workspace matches it."),
        match exchange {
            Some(Exchange::Aws) => "Check the AWS trust for this identity's account and role in the penv.cloud console, under Connect a Platform.",
            Some(Exchange::Keypair) => "Enroll this machine again with penv machine enroll <secret>, using a fresh enrolment secret from the console.",
            _ => "Check the OIDC trust in the penv.cloud console, under Connect a Platform: issuer, subject and claims must match this job. A GitHub token must carry event_name, which Actions tokens do.",
        },
    )
    .with_exit(Exit::Auth)
}

/// Everything penv says while a command is still working goes to stderr, so
/// stdout stays the one object the output contract promises.
pub fn require(provider: &Provider, capability: Capability) -> Result<(), CliError> {
    if provider.can(capability) {
        return Ok(());
    }
    Err(CliError::new(
        "unsupported",
        format!(
            "{} cannot {}, so penv sends it no request.",
            provider.name,
            capability.as_str()
        ),
        "Run this against a provider that can, with --provider or @penv=<provider>:org/project.",
    ))
}

pub fn note(line: &str) {
    crate::ui::note(line);
}

/// A picker left with Esc or Ctrl-C.
pub fn cancelled(_: std::io::Error) -> CliError {
    CliError::new(
        "cancelled",
        "nothing was chosen, so nothing changed.",
        "Run the command again to choose.",
    )
}

/// Settle which certificate authorities penv trusts before the first request:
/// the compiled-in roots, or the bundle `SSL_CERT_FILE` names.
pub fn trust(env: &Env, agent: bool) -> Result<(), CliError> {
    penv_cloud::tls::configure(env.as_map(), agent).map_err(|message| {
        CliError::new(
            "untrusted_ca_bundle",
            message,
            "Unset SSL_CERT_FILE to use the roots built into penv, or point it at a bundle the system owns, such as /etc/ssl/certs/ca-certificates.crt.",
        )
    })
}

/// Open a page the server named, when it is one penv would send a credential
/// to on the same host as the API; anything else is only printed, for the
/// person to open themselves. No shell ever reads the URL.
pub fn open_browser(url: &str, base_url: &str) -> bool {
    if !openable(url, base_url) {
        return false;
    }
    let (program, args): (&str, Vec<&str>) = if cfg!(windows) {
        ("rundll32", vec!["url.dll,FileProtocolHandler", url])
    } else if cfg!(target_os = "macos") {
        ("open", vec![url])
    } else {
        ("xdg-open", vec![url])
    };
    std::process::Command::new(program)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .is_ok()
}

/// https on the API's own host. Plain http only where the API itself is the
/// loopback server a test or a local build runs.
fn openable(url: &str, base_url: &str) -> bool {
    let (Ok(url), Some(base_host)) = (
        penv_cloud::api::checked_url(url),
        penv_cloud::api::url_host(base_url),
    ) else {
        return false;
    };
    let secure = url.starts_with("https://") || base_url.starts_with("http://");
    secure && penv_cloud::api::url_host(&url).is_some_and(|host| host == base_host)
}

/// The project name `push` offers for a directory.
pub fn project_name(dir: &Path) -> String {
    dir.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "app".to_string())
}

/// Reads environments for one command: the provider opens once, a bearer is minted
/// once per org for as long as the session's lifetime allows and only when the
/// server has to be asked, and each address is read once, penv.cloud's through
/// this host's cache.
pub struct Fetcher<'a> {
    env: &'a Env,
    detection: &'a Detection,
    opened: Option<Opened>,
    bearers: Vec<Minted>,
    read: Vec<(String, Vec<penv_cloud::api::CloudKey>)>,
    /// What a vendor has at the addresses read, and penv does not read.
    pub other_kind: Vec<String>,
}

impl<'a> Fetcher<'a> {
    pub fn new(env: &'a Env, detection: &'a Detection) -> Fetcher<'a> {
        Fetcher {
            env,
            detection,
            opened: None,
            bearers: Vec::new(),
            read: Vec::new(),
            other_kind: Vec::new(),
        }
    }

    /// The keys stored at `at`, values and write times included.
    pub fn keys(&mut self, at: &Address) -> Result<Vec<penv_cloud::api::CloudKey>, CliError> {
        let label = at.to_string();
        if let Some((_, keys)) = self.read.iter().find(|(l, _)| *l == label) {
            return Ok(keys.clone());
        }
        if self.opened.is_none() {
            self.opened = Some(Opened::open(self.env, self.detection)?);
        }
        let cloud = match self.opened.as_ref().expect("opened above") {
            Opened::Cloud(cloud) => cloud,
            Opened::Vendor(vendor) => {
                let held = vendor.read(at)?;
                vendor.report(at, &held);
                self.read.push((label, held.keys.clone()));
                self.other_kind.extend(held.other_kind);
                return Ok(held.keys);
            }
        };
        if at.org.is_empty() {
            return Err(unlinked());
        }
        cloud.require(Capability::Read)?;
        let now = SystemClock.now();
        self.bearers
            .retain(|minted| reusable(&cloud.policy, minted, now));
        let minted = self
            .bearers
            .iter()
            .find(|minted| minted.org.eq_ignore_ascii_case(&at.org))
            .map(|minted| minted.bearer.clone());
        let credential = Once {
            kind: cloud.credential(self.env, Some(&at.org))?,
            minted: RefCell::new(minted),
        };
        let cache = cloud.cache(at, &credential);
        let spinner = crate::ui::spinner(&format!("Reading {at}"));
        let resolved = penv_cloud::cache::fetch(&cloud.api, &credential, at, cache.as_ref(), now)
            .map_err(|e| refuse(e, Some(at)))?;
        spinner.stop(&format!("Read {at}"));
        if let Some(bearer) = credential.minted.into_inner()
            && !self
                .bearers
                .iter()
                .any(|minted| minted.org.eq_ignore_ascii_case(&at.org))
        {
            self.bearers.push(Minted {
                org: at.org.clone(),
                bearer,
                at: now,
            });
        }
        if resolved.offline_warning {
            crate::ui::warn(&format!(
                "{at} could not be reached, so this used the development values penv saved last time."
            ));
        }
        // A redacted key has a value; only a key with none is worth a warning.
        let unset: Vec<&str> = resolved
            .body
            .skipped
            .iter()
            .map(String::as_str)
            .filter(|name| !is_redacted(&resolved.body.keys, name))
            .collect();
        if !unset.is_empty() {
            crate::ui::warn(&format!(
                "no stored value in {at}: {}. Set one with penv set <KEY>.",
                unset.join(", ")
            ));
        }
        self.read.push((label, resolved.body.keys.clone()));
        Ok(resolved.body.keys)
    }

    /// The keys already read at the address `label` names, without asking again.
    pub fn read_at(&self, label: &str) -> &[penv_cloud::api::CloudKey] {
        self.read
            .iter()
            .find(|(l, _)| l == label)
            .map_or(&[], |(_, keys)| keys.as_slice())
    }

    /// Whether the provider read last can do this; false before any read.
    pub fn can(&self, capability: Capability) -> bool {
        match &self.opened {
            Some(Opened::Cloud(cloud)) => cloud.provider.can(capability),
            _ => false,
        }
    }

    pub fn values(&mut self, at: &Address) -> Result<penv_schema::Values, CliError> {
        Ok(self
            .keys(at)?
            .into_iter()
            .filter_map(|key| Some((key.name, key.value?)))
            .collect())
    }

    /// The keys stored at `at` that this identity is not given: present, and
    /// withheld because the environment is write-only.
    pub fn redacted(&mut self, at: &Address) -> Result<Vec<String>, CliError> {
        Ok(self
            .keys(at)?
            .into_iter()
            .filter(|key| key.redacted)
            .map(|key| key.name)
            .collect())
    }
}

/// Whether `skipped` (`path/name` or a bare name) is a key the server withheld.
fn is_redacted(keys: &[penv_cloud::api::CloudKey], skipped: &str) -> bool {
    keys.iter()
        .any(|key| key.redacted && (key.address() == skipped || key.name == skipped))
}

/// A bearer one org's read proved, and when.
struct Minted {
    org: String,
    bearer: Bearer,
    at: u64,
}

/// A bearer is used again only inside both the session's lifetime and the one
/// the server granted: an agent never holds one for longer than its own.
fn reusable(policy: &Policy, minted: &Minted, now: u64) -> bool {
    policy.reuses(minted.at, now) && minted.bearer.expires_at.is_none_or(|at| now < at)
}

/// A credential proved at most once per command, however many addresses ask.
struct Once<'k> {
    kind: Box<dyn Obtain + 'k>,
    minted: RefCell<Option<Bearer>>,
}

impl Obtain for Once<'_> {
    fn obtain(&self, api: &Api, now: u64) -> penv_cloud::Result<Bearer> {
        if let Some(bearer) = self.minted.borrow().clone() {
            return Ok(bearer);
        }
        let bearer = self.kind.obtain(api, now)?;
        *self.minted.borrow_mut() = Some(bearer.clone());
        Ok(bearer)
    }

    fn identity(&self) -> Option<String> {
        self.kind.identity()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use penv_cloud::error::ApiError;
    use penv_schema::{BaseType, Type};

    #[test]
    fn an_agent_mints_again_once_its_own_lifetime_is_up_whatever_the_server_granted() {
        let minted = Minted {
            org: "acme".into(),
            bearer: Bearer::until("pck_FAKE", 1_000 + 900),
            at: 1_000,
        };
        let agent = Policy::agent();
        assert!(reusable(&agent, &minted, 1_299));
        assert!(!reusable(&agent, &minted, 1_300));
        assert!(reusable(&Policy::human(), &minted, 1_899));
        assert!(!reusable(&Policy::human(), &minted, 1_900));

        let short = Minted {
            bearer: Bearer::until("pck_FAKE", 1_060),
            ..minted
        };
        assert!(
            !reusable(&agent, &short, 1_060),
            "nor past what the server granted"
        );
    }

    #[test]
    fn a_forbidden_environment_is_exit_six_and_names_itself() {
        let at = Address::new("acme", "api", "production");
        let error = refuse(ApiError::new(403, "forbidden").into(), Some(&at));
        assert_eq!(error.exit, Exit::EnvironmentRefused);
        assert!(
            error.message.contains("acme/api/production"),
            "{}",
            error.message
        );
    }

    #[test]
    fn each_cloud_refusal_the_cli_can_act_on_is_named_for_what_it_means() {
        let at = Address::new("acme", "api", "production");
        for (status, code, says) in [
            (
                409,
                "project_taken",
                "a project with that name already exists",
            ),
            (409, "undecryptable", "cannot decrypt it"),
            (400, "name_invalid", "refused a key's name or path"),
            (409, "redacted", "is write-only in penv.cloud"),
        ] {
            let error = refuse(ApiError::new(status, code).into(), Some(&at));
            assert_eq!(error.code, code);
            assert!(error.message.contains(says), "{code}: {}", error.message);
        }
    }

    #[test]
    fn a_write_only_refusal_is_exit_six_and_says_reveal_is_not_available() {
        let at = Address::new("acme", "api", "production");
        let error = refuse(ApiError::new(409, "redacted").into(), Some(&at));
        assert_eq!(error.exit, Exit::EnvironmentRefused);
        assert!(
            error.message.contains("acme/api/production"),
            "{}",
            error.message
        );
        assert!(
            error.fix.contains("Reveal is not available"),
            "{}",
            error.fix
        );

        let unnamed = refuse(ApiError::new(409, "redacted").into(), None);
        assert_eq!(unnamed.code, "redacted");
        assert!(
            unnamed.message.starts_with("that environment"),
            "{}",
            unnamed.message
        );
    }

    #[test]
    fn a_slug_where_a_workspace_id_belongs_says_where_the_id_is() {
        let refused = refuse(CloudError::NotWorkspaceId("acme".into()), None);
        assert_eq!(refused.code, "audience_not_workspace_id");
        assert_eq!(refused.exit, Exit::Auth);
        assert!(refused.message.contains("acme"), "{}", refused.message);
        assert!(
            refused.fix.contains("Replace acme in @penv="),
            "{}",
            refused.fix
        );
        assert!(
            refused.fix.contains("Settings → Organization"),
            "{}",
            refused.fix
        );
    }

    #[test]
    fn the_server_s_own_audience_message_is_shown_as_written() {
        let said =
            "Use the workspace id instead: the Organization ID under Settings, Organization.";
        let refused = refuse(
            ApiError::new(400, "audience_not_workspace_id")
                .saying(Some(said))
                .into(),
            None,
        );
        assert_eq!(refused.code, "audience_not_workspace_id");
        assert_eq!(refused.message, said);
        let bare = refuse(ApiError::new(400, "audience_not_workspace_id").into(), None);
        assert!(bare.message.contains("by its id"), "{}", bare.message);
    }

    #[test]
    fn each_machine_login_refusal_says_what_to_change() {
        use penv_cloud::Exchange;
        let during =
            |status, code, kind| refuse(ApiError::new(status, code).during(kind).into(), None);

        let trigger = during(403, "refused", Exchange::Oidc);
        assert_eq!((trigger.code, trigger.exit), ("refused", Exit::Auth));
        assert!(
            trigger
                .fix
                .contains("push, pull_request or workflow_dispatch"),
            "{}",
            trigger.fix
        );

        let expired = during(401, "expired", Exchange::Oidc);
        assert_eq!(expired.code, "expired");
        assert!(
            expired.message.contains("token has expired"),
            "{}",
            expired.message
        );
        assert!(
            !expired.fix.contains("penv login"),
            "a CI job cannot sign in: {}",
            expired.fix
        );

        let untrusted = during(401, "unauthorized", Exchange::Oidc);
        assert_eq!(untrusted.code, "unauthorized");
        assert!(
            untrusted.fix.contains("Connect a Platform"),
            "{}",
            untrusted.fix
        );
        assert!(untrusted.fix.contains("event_name"), "{}", untrusted.fix);
        let aws = during(401, "unauthorized", Exchange::Aws);
        assert!(
            aws.message.contains("signed AWS request"),
            "{}",
            aws.message
        );

        let unavailable = during(503, "unavailable", Exchange::Aws);
        assert_eq!(unavailable.code, "unavailable");
        assert!(
            unavailable.message.contains("could not verify"),
            "{}",
            unavailable.message
        );
    }

    #[test]
    fn an_ended_login_says_to_sign_in_again_and_why_logins_end() {
        for code in ["expired", "unauthorized"] {
            let ended = refuse(ApiError::new(401, code).into(), None);
            assert_eq!(ended.exit, Exit::Auth);
            assert!(
                ended.fix.starts_with("Run penv login again."),
                "{}",
                ended.fix
            );
            assert!(ended.fix.contains("90 days at most"), "{}", ended.fix);
        }
    }

    #[test]
    fn a_sign_in_policy_refusal_is_shown_as_the_workspace_wrote_it() {
        let said = "Acme requires single sign-on. Sign in to penv.cloud with your Acme SSO, then run penv login again.";
        let policy = refuse(
            ApiError::new(403, "forbidden").saying(Some(said)).into(),
            Some(&Address::new("acme", "api", "production")),
        );
        assert_eq!((policy.code, policy.exit), ("forbidden", Exit::Auth));
        assert_eq!(policy.message, said);

        let plain = refuse(ApiError::new(403, "forbidden").into(), None);
        assert!(
            plain.message.starts_with("your account is not allowed"),
            "{}",
            plain.message
        );
    }

    #[test]
    fn a_missing_address_may_be_a_workspace_the_login_was_not_approved_for() {
        let at = Address::new("globex", "api", "production");
        let missing = refuse(ApiError::new(404, "not_found").into(), Some(&at));
        assert!(
            missing.fix.contains("this login was approved for a different workspace; run penv login again and choose it"),
            "{}",
            missing.fix
        );
    }

    #[test]
    fn each_write_refusal_names_what_the_server_named() {
        let at = Address::new("acme", "api", "production");
        let with = |status, code, detail: &str| {
            refuse(
                ApiError::new(status, code).detailing(Some(detail)).into(),
                Some(&at),
            )
        };
        let name = with(400, "name_invalid", "db/a b is not a valid name");
        assert_eq!((name.code, name.exit), ("name_invalid", Exit::Validation));
        assert!(
            name.message.contains("db/a b is not a valid name"),
            "{}",
            name.message
        );

        let large = with(413, "value_too_large", "CERT exceeds 262144 bytes");
        assert_eq!(large.code, "value_too_large");
        assert!(large.message.contains("CERT"), "{}", large.message);
        assert!(large.fix.contains("256 KiB"), "{}", large.fix);

        for code in ["too_many_keys", "body_too_large"] {
            let bug = refuse(ApiError::new(413, code).into(), Some(&at));
            assert_eq!(bug.code, code);
            assert!(bug.message.contains("a bug in penv"), "{}", bug.message);
        }

        let approval = with(
            409,
            "machine_change_requires_approval",
            "production requires two approvers",
        );
        assert_eq!(approval.code, "machine_change_requires_approval");
        assert!(
            approval.message.contains("acme/api/production"),
            "{}",
            approval.message
        );
        assert!(
            approval
                .message
                .contains("production requires two approvers"),
            "{}",
            approval.message
        );
        assert!(approval.fix.contains("change request"), "{}", approval.fix);
    }

    #[test]
    fn a_key_the_server_would_refuse_is_refused_before_sending_and_never_shown() {
        use penv_cloud::api::CloudKey;
        let big = CloudKey {
            name: "CERT".into(),
            value: Some("FAKE".repeat(70_000)),
            ..CloudKey::default()
        };
        let refused = writable(&[big]).unwrap_err();
        assert_eq!(refused.code, "value_too_large");
        assert!(refused.message.contains("CERT"), "{}", refused.message);
        assert!(
            refused.message.contains("Nothing was sent"),
            "{}",
            refused.message
        );
        assert!(!refused.message.contains("FAKE"));

        let named = CloudKey {
            name: "a/b".into(),
            ..CloudKey::default()
        };
        assert_eq!(writable(&[named]).unwrap_err().code, "name_invalid");
        assert!(
            writable(&[CloudKey {
                name: "OK".into(),
                ..CloudKey::default()
            }])
            .is_ok()
        );
    }

    #[test]
    fn a_withheld_key_is_not_a_key_with_no_value() {
        let keys = [
            penv_cloud::api::CloudKey {
                path: "db".into(),
                name: "DB_PASSWORD".into(),
                redacted: true,
                ..Default::default()
            },
            penv_cloud::api::CloudKey {
                name: "EMPTY".into(),
                ..Default::default()
            },
        ];
        assert!(is_redacted(&keys, "db/DB_PASSWORD"));
        assert!(is_redacted(&keys, "DB_PASSWORD"));
        assert!(!is_redacted(&keys, "EMPTY"));
    }

    #[test]
    fn the_refusals_carry_the_codes_the_design_publishes() {
        for (error, exit, code) in [
            (
                CloudError::NoCredential,
                Exit::NoCredential,
                "no_credential",
            ),
            (
                CloudError::Offline {
                    url: "https://penv.cloud".into(),
                    reason: "no route".into(),
                },
                Exit::NoCredential,
                "offline",
            ),
            (
                ApiError::new(401, "unauthorized").into(),
                Exit::Auth,
                "unauthorized",
            ),
            (ApiError::new(409, "cloned").into(), Exit::Auth, "cloned"),
        ] {
            let refused = refuse(error, None);
            assert_eq!(refused.exit, exit, "{}", refused.code);
            assert_eq!(refused.code, code);
        }
    }

    #[test]
    fn the_per_key_schema_drops_the_name_the_route_already_carries() {
        let key = Key {
            name: "PORT".into(),
            ty: Type::new(BaseType::Port),
            required: true,
            ..Key::default()
        };
        let json = key_schema(&key);
        assert_eq!(json.get("name"), None);
        assert_eq!(json["type"]["name"], "port");
        assert_eq!(json["required"], true);
    }

    #[test]
    fn a_schema_with_no_header_is_not_an_address() {
        assert!(address(&Schema::default(), "development").is_err());
        let cloud = Schema {
            org: Some("acme".into()),
            project: Some("api".into()),
            ..Schema::default()
        };
        assert_eq!(
            address(&cloud, "development").unwrap().to_string(),
            "acme/api/development"
        );
    }

    #[test]
    fn only_a_page_on_the_api_s_own_host_is_opened() {
        let base = "https://penv.cloud";
        assert!(openable("https://penv.cloud/device", base));
        assert!(openable("https://PENV.cloud/device?code=AB&x=1", base));
        for url in [
            "https://evil.example/device",
            "https://penv.cloud.evil.example/device",
            "http://penv.cloud/device",
            "https://u@penv.cloud/device",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "calc.exe",
            "https://evil.example/&calc",
        ] {
            assert!(!openable(url, base), "{url}");
        }
        let local = "http://127.0.0.1:8787";
        assert!(openable("http://127.0.0.1:8787/device", local));
        assert!(!openable("http://localhost:8787/device", local));
    }

    #[test]
    fn a_name_made_only_of_dots_says_which_part_to_rename() {
        let refused = refuse(CloudError::DotSegment("environment"), None);
        assert_eq!(refused.code, "dot_name");
        assert!(refused.fix.contains("environment"), "{}", refused.fix);
    }

    #[test]
    fn a_command_the_provider_does_not_declare_is_refused_by_name() {
        let read_only = Provider {
            slug: "readonly",
            name: "Read Only",
            default_url: "https://readonly.example",
            capabilities: &[Capability::Read],
        };
        assert!(require(&read_only, Capability::Read).is_ok());
        let refused = require(&read_only, Capability::Write).unwrap_err();
        assert_eq!(refused.code, "unsupported");
        assert_eq!(
            refused.message,
            "Read Only cannot write, so penv sends it no request."
        );
    }

    #[test]
    fn a_project_is_named_after_its_directory() {
        assert_eq!(project_name(Path::new("/src/api-gateway")), "api-gateway");
        assert_eq!(project_name(Path::new("")), "app");
    }

    fn host_keys() -> Vec<penv_cloud::api::CloudKey> {
        vec![
            penv_cloud::api::CloudKey {
                name: "STRIPE".into(),
                schema: Some(serde_json::json!({ "sensitive": true, "hosts": ["api.stripe.com"] })),
                ..Default::default()
            },
            penv_cloud::api::CloudKey {
                name: "DB".into(),
                schema: Some(
                    serde_json::json!({ "sensitive": true, "hostsExpr": "url($X, host)" }),
                ),
                ..Default::default()
            },
        ]
    }

    /// A cloud that refuses any schema holding one of `refused`; returns each write's schemas.
    fn push_against(refused: &[&str]) -> (bool, Vec<[Value; 2]>) {
        let mut keys = host_keys();
        let mut sent = Vec::new();
        let result = with_hosts_fallback(&mut keys, |k| {
            sent.push([k[0].schema.clone().unwrap(), k[1].schema.clone().unwrap()]);
            let holds = k.iter().any(|key| {
                refused
                    .iter()
                    .any(|f| key.schema.as_ref().unwrap().get(f).is_some())
            });
            if holds {
                Err(penv_cloud::CloudError::Api(ApiError {
                    status: 400,
                    code: "schema_invalid".into(),
                    retry_after: None,
                    message: None,
                    detail: None,
                    exchange: None,
                }))
            } else {
                Ok(())
            }
        });
        (result.is_ok(), sent)
    }

    #[test]
    fn a_cloud_storing_both_host_forms_gets_one_write() {
        let (ok, sent) = push_against(&[]);
        assert!(ok);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0][0]["hosts"], serde_json::json!(["api.stripe.com"]));
        assert_eq!(sent[0][1]["hostsExpr"], "url($X, host)");
    }

    #[test]
    fn a_cloud_refusing_only_hosts_expr_keeps_the_static_hosts() {
        let (ok, sent) = push_against(&["hostsExpr"]);
        assert!(ok);
        assert_eq!(sent.len(), 2, "one retry, no more");
        assert_eq!(sent[1][0]["hosts"], serde_json::json!(["api.stripe.com"]));
        assert_eq!(sent[1][1], serde_json::json!({ "sensitive": true }));
    }

    #[test]
    fn a_cloud_refusing_both_host_forms_gets_neither() {
        let (ok, sent) = push_against(&["hosts", "hostsExpr"]);
        assert!(ok);
        assert_eq!(sent.len(), 3);
        assert_eq!(sent[2][0], serde_json::json!({ "sensitive": true }));
        assert_eq!(sent[2][1], serde_json::json!({ "sensitive": true }));
    }
}
