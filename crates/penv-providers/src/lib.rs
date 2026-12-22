//! Secrets providers as data. A provider is a folder: `provider.toml` and
//! `cases/*.toml`. The engine turns one into requests over an injected
//! transport, and `conformance` replays its cases with no network.

mod case;
pub mod conformance;
mod diagnostic;
mod engine;
mod folder;
mod pointer;
mod provider;
mod reader;
mod show;
mod sigv4;
mod spec;
mod template;

pub use diagnostic::{Diagnostic, Position};
pub use engine::Interpreter;
pub use folder::{BUILT_IN, BuiltIn, Folder, scaffold};
pub use provider::{
    Approve, Ask, Fault, Host, Kind, Login, MAX_BODY, Manage, Provider, Request, Response, TIMEOUT,
    Transport, Unreachable, Words, Write,
};
pub use show::{Shown, show};
pub use spec::{Spec, Var};
