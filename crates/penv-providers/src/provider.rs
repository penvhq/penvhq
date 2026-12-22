use std::collections::BTreeMap;
use std::fmt;
use std::rc::Rc;
use std::time::Duration;

use penv_cloud::Revealed;
use penv_cloud::{Address, Approval, CloudKey, Fetched, Org, Project, PutResult, Requested};

/// Where values come from. Commands talk to this and nothing vendor-specific.
pub trait Provider {
    /// The proof a cache is sealed against, found without the network. It holds
    /// the credential, so it is never shown. `None`: no cache.
    fn identity(&self, at: &Address) -> Result<Option<String>, Fault>;
    /// Every key of one environment, or `NotModified` for `ask.etag`.
    fn read(&self, ask: &Ask) -> Result<Fetched, Fault>;

    fn write(&self) -> Option<&dyn Write> {
        None
    }
    fn manage(&self) -> Option<&dyn Manage> {
        None
    }
    fn approve(&self) -> Option<&dyn Approve> {
        None
    }
    fn login(&self) -> Option<&dyn Login> {
        None
    }
}

pub struct Ask<'a> {
    /// What the person wrote; cache lifetimes follow it.
    pub at: &'a Address,
    /// The vendor's name for the environment.
    pub environment: &'a str,
    pub etag: Option<&'a str>,
    /// Seconds since the epoch.
    pub now: u64,
}

pub trait Write {
    fn push(&self, ask: &Ask, keys: &[CloudKey], prune: bool) -> Result<PutResult, Fault>;
    /// The vendor's name for the version it wrote, when it has versions.
    fn set(&self, ask: &Ask, key: &CloudKey) -> Result<Option<String>, Fault>;
    fn unset(&self, ask: &Ask, key: &CloudKey) -> Result<Option<String>, Fault>;
}

pub trait Manage {
    fn orgs(&self) -> Result<Vec<Org>, Fault>;
    fn projects(&self, org: &str) -> Result<Vec<Project>, Fault>;
}

pub trait Approve {
    fn ask(&self, at: &Address, key: &str) -> Result<Requested, Fault>;
    fn poll(&self, id: &str) -> Result<Approval, Fault>;
    fn redeem(&self, id: &str) -> Result<Revealed, Fault>;
}

pub trait Login {
    fn sign_in(&self, say: &mut dyn FnMut(&str)) -> Result<(), Fault>;
    fn revoke(&self) -> Result<bool, Fault>;
}

/// All a provider gets from penv.
#[derive(Clone)]
pub struct Host {
    /// A root the environment chose over the definition's own.
    pub url: Option<String>,
    pub env: Rc<BTreeMap<String, String>>,
    /// Only a repository file names the root, so no credential goes to it.
    pub withheld: bool,
    pub transport: Rc<dyn Transport>,
}

/// The largest answer the engine accepts.
pub const MAX_BODY: usize = 8 * 1024 * 1024;
/// How long one request may take, from connecting to the last byte.
pub const TIMEOUT: Duration = Duration::from_secs(30);

/// Sends one request. An implementation follows no redirect, gives up after
/// [`TIMEOUT`], and stops reading once a body is past [`MAX_BODY`]: it hands over
/// the `MAX_BODY + 1` bytes it has, which the engine refuses.
pub trait Transport {
    fn send(&self, request: &Request) -> Result<Response, Unreachable>;
}

pub struct Unreachable;

pub struct Request {
    /// The `[[read]]` that sends it, from 0.
    pub step: usize,
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<_> = self.headers.iter().map(|(name, _)| name).collect();
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("headers", &names)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    NoCredential,
    Offline,
    Auth,
    Denied,
    NotFound,
    RateLimited,
    Unavailable,
    InvalidResponse,
    /// The definition, a setting or the address cannot be used. Nothing was sent.
    Invalid,
}

impl Kind {
    /// The word `[errors]` and a case's `outcome` use.
    pub fn word(self) -> &'static str {
        match self {
            Kind::NoCredential => "no_credential",
            Kind::Offline => "offline",
            Kind::Auth => "auth",
            Kind::Denied => "denied",
            Kind::NotFound => "not_found",
            Kind::RateLimited => "rate_limited",
            Kind::Unavailable => "unavailable",
            Kind::InvalidResponse => "invalid_response",
            Kind::Invalid => "invalid",
        }
    }

    /// What a case may expect. `[errors]` maps to all but the last.
    pub const OUTCOMES: [Kind; 6] = [
        Kind::Auth,
        Kind::Denied,
        Kind::NotFound,
        Kind::RateLimited,
        Kind::Unavailable,
        Kind::InvalidResponse,
    ];

    pub fn outcome(word: &str) -> Option<Kind> {
        Kind::OUTCOMES.into_iter().find(|kind| kind.word() == word)
    }

    /// The exit code a command ends with.
    pub fn exit(self) -> u8 {
        match self {
            Kind::NoCredential | Kind::Offline => 5,
            Kind::Auth => 2,
            Kind::Denied => 6,
            Kind::Invalid => 3,
            Kind::NotFound | Kind::RateLimited | Kind::Unavailable | Kind::InvalidResponse => 1,
        }
    }
}

/// Why a provider gave no answer, in penv's own words. Vendor text has no way
/// in: nothing here is built from a response body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fault {
    pub kind: Kind,
    pub status: Option<u16>,
    /// The `provider.toml` field that decided, such as `read.0.keys`.
    pub field: Option<String>,
    pub words: Option<Box<Words>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Words {
    pub code: &'static str,
    pub message: String,
    pub fix: String,
}
