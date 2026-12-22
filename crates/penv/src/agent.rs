//! The one place the pure detector is wired to this process: the environment,
//! the terminal, the filesystem and the parent chain.

use penv_agent::{Context, Detection, detect};

use crate::ancestry::Processes;
use crate::env::Env;
use crate::error::{CliError, Exit};

pub fn detect_here(env: &Env, tty: bool) -> Detection {
    let exists = |path: &str| std::path::Path::new(path).exists();
    let processes = Processes;
    let mut cx = Context::new(env.as_map());
    cx.tty = tty;
    cx.git_editor_noninteractive = penv_agent::git_editor_noninteractive(env.as_map());
    cx.path_exists = &exists;
    cx.ancestry = &processes;
    detect(&cx)
}

static FLAGGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Remember that `--agent` was passed, for checks deep in a command that only
/// see what detection found.
pub fn flag_session() {
    FLAGGED.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// True when `--agent` was passed to this process.
pub fn flagged() -> bool {
    FLAGGED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Refuses an agent, detected or declared; a terminal is never taken as proof of
/// a person. `alternative` is what to do instead, where there is something.
pub fn person_only(
    detection: &Detection,
    agent_flag: bool,
    what: &str,
    alternative: Option<&str>,
) -> Result<(), CliError> {
    if !agent_flag && !detection.is_agent() {
        return Ok(());
    }
    let name = detection.name();
    let mut fix = "Run it yourself".to_string();
    if agent_flag {
        fix.push_str(" without --agent");
    }
    // The first marker is the one that named the agent.
    if let (Some(name), Some(marker)) = (name, detection.markers.first()) {
        if marker.starts_with("ancestry:") || *marker == "PS1" {
            fix.push_str(&format!(" in a terminal that {name} did not start"));
        } else if marker.starts_with('/') {
            fix.push_str(&format!(" on a machine without {marker}"));
        } else {
            let variable = marker.split('=').next().unwrap_or(marker);
            fix.push_str(&format!(" where {variable} is not set"));
        }
    }
    if let Some(alternative) = alternative {
        fix.push_str(&format!(", {alternative}"));
    }
    fix.push('.');
    Err(CliError::new(
        "agent_session",
        format!(
            "{what}, and this session is {}.",
            name.unwrap_or("an agent")
        ),
        fix,
    )
    .with_exit(Exit::Auth))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_agent_flag_refuses_without_detection() {
        let human = Detection::default();
        assert!(person_only(&human, false, "x", None).is_ok());
        let refused = person_only(&human, true, "x", None).expect_err("--agent is refused");
        assert_eq!(refused.code, "agent_session");
        assert_eq!(refused.message, "x, and this session is an agent.");
        assert_eq!(refused.fix, "Run it yourself without --agent.");
    }

    #[test]
    fn the_fix_names_the_marker_and_the_alternative() {
        let env = penv_agent::Env::from([("AI_AGENT".to_string(), "bot".to_string())]);
        let detection = detect(&Context::new(&env));
        let refused = person_only(&detection, false, "x", Some("or do y")).expect_err("an agent");
        assert_eq!(
            refused.fix,
            "Run it yourself where AI_AGENT is not set, or do y."
        );
    }
}
