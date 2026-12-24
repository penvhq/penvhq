//! Secrets providers as data. A provider is a folder: `provider.toml` and
//! `cases/*.toml`. The engine turns one into requests over an injected
//! transport, and `conformance` replays its cases with no network.

mod address;
mod case;
pub mod conformance;
mod diagnostic;
mod engine;
mod folder;
mod pointer;
mod program;
mod provider;
mod reader;
mod show;
mod sigv4;
mod spec;
mod template;

pub use address::{missing_colon, split};
pub use diagnostic::{Diagnostic, Position};
pub use engine::{
    Action, Change, Done, Entry, Found, Held, Interpreter, Names, Note, Outcome, Plan, Planned,
    Report, Setting, Standing, StoreFound, Target,
};
pub use folder::{BUILT_IN, BuiltIn, Chosen, Folder, bad_name, find, find_in, scaffold};
pub use program::{Finished, NoPrograms, NotStarted, Program, Programs, Starts};
pub use provider::{
    Ask, Fault, Host, Kind, MAX_BODY, Request, Response, TIMEOUT, Transport, Unreachable, Words,
};
pub use show::{Shown, show};
pub use spec::{Spec, Store, StoreType, Var};
