//! The penv binary: the command tree, the manifest it publishes, the output
//! contract and the exit codes. I/O lives here; the parsing and validation it
//! calls are pure.

pub mod added;
pub mod agent;
pub mod ancestry;
pub mod bundle;
pub mod claim;
pub mod cli;
pub mod commands;
pub mod completions;
pub mod config;
pub mod env;
pub mod error;
pub mod files;
pub mod gitexposure;
#[cfg(unix)]
pub mod interrupt;
pub mod keys;
pub mod localcrypt;
pub mod manifest;
pub mod output;
pub mod picker;
pub mod preload;
pub mod programs;
pub mod prompt;
pub mod providers;
pub mod reserved;
pub mod sealed;
pub mod source;
pub mod tty;
pub mod ui;
pub mod upgrade;
pub mod usage;
pub mod vendor;
