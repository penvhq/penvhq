use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use penv_cloud::error::printable;
use penv_cloud::{Keychain, NoKeychain};
use penv_providers::{BUILT_IN, Folder, Spec, bad_name, conformance, scaffold, show};
use serde_json::{Value, json};

use crate::added::{self, Added};
use crate::agent::{detect_here, in_ci, is_agent, person_only};
use crate::cli::ProviderCommand;
use crate::env::Env;
use crate::error::{CliError, Exit};
use crate::files;
use crate::output::{Output, Report, Style, table};
use crate::programs::{self, PINS, Pinned, Runner};
use crate::providers;

/// Asks a person: the lines to read, the question, and the command for the
/// refusal where no one can answer.
pub type Asks<'a> = &'a dyn Fn(&[String], &str, &str) -> Result<bool, CliError>;

/// What `add` and `rm` change, and who they ask.
pub struct Machine<'a> {
    pub cwd: &'a Path,
    pub env: &'a Env,
    pub ci: bool,
    pub programs: Rc<dyn Keychain>,
    pub added: Added,
    pub ask: Asks<'a>,
}

pub fn run(
    out: &Output,
    cwd: &Path,
    command: &ProviderCommand,
    env: &Env,
    agent_flag: bool,
) -> Result<Report, CliError> {
    let person = |what: &str| {
        let detection = detect_here(env, std::io::stdout().is_terminal());
        person_only(&detection, agent_flag, what, None)
    };
    let machine = || Machine {
        cwd,
        env,
        ci: in_ci(env) && !is_agent(env),
        programs: match programs::keychain() {
            Some(store) => Rc::new(store),
            None => Rc::new(NoKeychain),
        },
        added: Added::here(),
        ask: &ask,
    };
    match command {
        ProviderCommand::Ls => ls(&Added::here(), &out.style()),
        ProviderCommand::Show { provider } => shown(&Added::here(), provider, env),
        ProviderCommand::New { slug } => new(cwd, slug),
        ProviderCommand::Test { provider } => test(&Added::here(), cwd, provider),
        ProviderCommand::Add { provider, program } => {
            person("only a person may add a provider")?;
            add(&machine(), provider, program.as_deref())
        }
        ProviderCommand::Rm { provider } => {
            person("only a person may remove a provider")?;
            rm(&machine(), provider)
        }
    }
}

fn ask(lines: &[String], question: &str, replay: &str) -> Result<bool, CliError> {
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err(unanswered(replay));
    }
    for line in lines {
        eprintln!("{line}");
    }
    let answer = crate::prompt::read_line(&format!("{question} [y/N] "))?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn unanswered(replay: &str) -> CliError {
    CliError::new(
        "confirmation_required",
        "a person has to confirm this, and there is no terminal to ask in. Nothing changed.",
        format!("Run it yourself in a terminal: {replay}"),
    )
    .with_exit(Exit::Confirmation)
    .with("replay", json!(replay))
}

fn declined() -> CliError {
    CliError::new(
        "cancelled",
        "the answer was no, so nothing changed.",
        "Run it again and answer y to go on.",
    )
}

/// A folder's file. Why it does not load is for `test` to say.
fn load(folder: &Folder) -> Result<Spec, CliError> {
    let text = folder.file("provider.toml").unwrap_or_default();
    Spec::parse(&folder.slug, text).map_err(|_| {
        CliError::new(
            "provider_invalid",
            format!("The definition of {} does not load.", folder.slug),
            format!("Run penv provider test {}.", folder.slug),
        )
    })
}

/// The folder a word names. A product named after a dot must be one it has.
fn named(added: &Added, word: &str) -> Result<Folder, CliError> {
    if let Some(own) = penv_cloud::provider::find(word) {
        return Err(CliError::new(
            "unsupported",
            format!("{} is penv.cloud, which has no folder.", own.slug),
            "Write # @penv=<org>/<project> in .env.schema, then run penv login.",
        ));
    }
    if word.contains('.') {
        providers::find_with(word, || added.clone())?;
    }
    providers::folder(word, || added.clone())
}

fn ls(added: &Added, style: &Style) -> Result<Report, CliError> {
    let shipped = BUILT_IN.iter().map(|one| (one.slug.to_string(), true));
    let mine = added.slugs().into_iter().map(|slug| (slug, false));
    let mut listed = Vec::new();
    let mut rows = Vec::new();
    for (slug, built_in) in shipped.chain(mine) {
        let from = if built_in { "penv" } else { "you" };
        match named(added, &slug).and_then(|folder| load(&folder)) {
            Ok(spec) => {
                let names = spec.names().into_iter();
                let words: Vec<String> = names.map(|name| spec.provider(name)).collect();
                let program = spec.starts().map(|starts| starts.name);
                let over = program.as_deref().unwrap_or("https").to_string();
                rows.extend(words.iter().map(|word| {
                    let title = printable(&spec.title);
                    vec![word.clone(), title, over.clone(), from.into()]
                }));
                listed.push(json!({
                    "slug": slug, "title": spec.title, "providers": words,
                    "loads": true, "builtIn": built_in, "program": program,
                }));
            }
            Err(error) => {
                let why = error.code;
                rows.push(vec![slug.clone(), why.into(), "-".into(), from.into()]);
                listed.push(json!({
                    "slug": slug, "loads": false, "builtIn": built_in, "error": why,
                }));
            }
        }
    }
    let text = table(&["PROVIDER", "VENDOR", "READ WITH", "FROM"], &rows, style);
    Ok(Report::new(json!({ "providers": listed }), text).listing())
}

fn shown(added: &Added, word: &str, env: &Env) -> Result<Report, CliError> {
    let folder = named(added, word)?;
    let spec = load(&folder)?;
    let present = |name: &str| env.get(name).is_some_and(|value| !value.is_empty());
    let shown = show(&spec, present);
    let mut json = serde_json::to_value(&shown).unwrap_or_default();
    json["builtIn"] = json!(Folder::built_in(&folder.slug).is_some());
    let mut next = shown.next;
    let mut lines = vec![printable(&shown.title)];
    for product in &shown.providers {
        lines.push(format!("  schema   {}", product.schema_line));
        for (part, place) in &product.address {
            lines.push(format!("  {part:<12} {}", printable(place)));
        }
        for store in &product.stores {
            let can = store.capabilities.join(", ");
            lines.push(format!("  {}: {can}", store.kind));
        }
    }
    for needed in shown.credentials.iter().chain(&shown.settings) {
        let state = match (needed.present, needed.optional || needed.default.is_some()) {
            (true, _) => "set",
            (false, true) => "not set, optional",
            (false, false) => "not set",
        };
        lines.push(format!("  {}: {state}", needed.env));
    }
    if let Some(starts) = spec.starts() {
        // Where the file has several stores, each word has its own approval.
        let first = shown.providers.first().map(|one| one.provider.as_str());
        let provider = first.filter(|_| !word.contains('.')).unwrap_or(word);
        let checked = Runner::here(&spec.title, env)
            .check(provider, &starts.name)
            .map_err(|error| (error.code, error.fix));
        let state = match checked {
            Ok(approval) => {
                json["program"] = json!({
                    "name": starts.name, "allowed": true, "sha256": approval.sha256,
                });
                "allowed"
            }
            Err((code, fix)) => {
                json["program"] = json!({"name": starts.name, "allowed": false, "error": code});
                json["ready"] = json!(false);
                next = match shown.ready {
                    true => fix,
                    false => format!("{next} {fix}"),
                };
                json["next"] = json!(next);
                code
            }
        };
        lines.push(format!("  program {}: {state}", starts.name));
    }
    lines.push(next);
    Ok(Report::new(json, lines.join("\n")).listing())
}

/// Where the providers penv ships are, in a checkout of penv itself.
fn shipped(cwd: &Path) -> Option<PathBuf> {
    let mut above = cwd.ancestors();
    above.find_map(|dir| {
        let providers = dir.join("crates/penv-providers/providers");
        providers.is_dir().then_some(providers)
    })
}

fn new(cwd: &Path, slug: &str) -> Result<Report, CliError> {
    if let Some(why) = bad_name(slug) {
        return Err(CliError::new(
            "field_invalid",
            why,
            "Choose a name such as acme-vault.",
        ));
    }
    let shipped = shipped(cwd);
    if shipped.is_none() && Folder::built_in(slug).is_some() {
        return Err(CliError::new(
            "exists",
            format!("penv ships a provider named {slug}, and no other can take its place."),
            "Choose another name.",
        ));
    }
    let root = shipped.as_deref().unwrap_or(cwd).join(slug);
    // Checked before anything is made: the folder may be a link out of the repository.
    let repository = match &shipped {
        Some(providers) => providers.ancestors().nth(3).unwrap_or(providers),
        None => cwd,
    };
    files::within(repository, &root)?;
    if root.exists() {
        return Err(CliError::new(
            "exists",
            format!("{} is already there.", files::show(&root)),
            format!("Edit it, then run penv provider test {slug}."),
        ));
    }
    let mut created = Vec::new();
    for (path, text) in scaffold(slug).files {
        let path = root.join(path);
        files::write_file_making_parents(&path, &text)?;
        created.push(files::show(&path));
    }
    let next = format!(
        "Fill cases/read.toml from the vendor's docs, then provider.toml. Then run penv provider test {slug}."
    );
    let text = format!("wrote {}\n{next}", files::show(&root));
    Ok(Report::new(
        json!({ "created": created, "next": next }),
        text,
    ))
}

/// Told apart from a name, so a folder never stands in for a provider.
fn is_path(word: &str) -> bool {
    word.starts_with('.') || word.contains(std::path::is_separator)
}

/// Replays the cases. It sends nothing and installs nothing.
fn test(added: &Added, cwd: &Path, target: &str) -> Result<Report, CliError> {
    // In penv's own repository the folder being edited, not the copy inside
    // this binary.
    let shipped = shipped(cwd);
    let edited = shipped.as_ref().map(|dir| dir.join(target));
    let folder = match edited.filter(|dir| bad_name(target).is_none() && dir.is_dir()) {
        Some(dir) => added::read(&dir)?,
        None if is_path(target) => added::read(&cwd.join(target))?,
        None => match Folder::built_in(target) {
            Some(folder) => folder,
            None if cwd.join(target).is_dir() => added::read(&cwd.join(target))?,
            None => named(added, target)?,
        },
    };
    let report = conformance::run(&folder);
    let mut json = serde_json::to_value(&report).unwrap_or_default();
    if report.ok {
        if shipped.is_none() && is_path(target) {
            json["next"] = json!(format!("A person adds it with penv provider add {target}."));
        }
        let (cases, checks) = (report.cases.passed, report.checks.passed);
        let mut text = format!("{} passes: {cases} cases, {checks} checks.", folder.slug);
        if !report.assumed.is_empty() {
            let assumed = report.assumed.join(", ");
            text.push_str(&format!("\nNo vendor page behind: {assumed}."));
        }
        return Ok(Report::new(json, text));
    }
    let mut lines: Vec<String> = report.diagnostics.iter().map(said).collect();
    lines.extend(report.missing.iter().map(|name| {
        format!("cases/{name}.toml is missing. Every provider of this kind needs it.")
    }));
    Ok(Report::new(json, lines.join("\n")).with_exit(Exit::Validation))
}

fn said(found: &penv_providers::Diagnostic) -> String {
    let (line, column) = (found.at.line, found.at.column);
    printable(&format!(
        "{}:{line}:{column} {}: {} {}",
        found.file, found.code, found.message, found.fix
    ))
}

pub fn add(machine: &Machine<'_>, target: &str, pinned: Option<&str>) -> Result<Report, CliError> {
    let slug = target.split('.').next().unwrap_or_default();
    let built_in = match is_path(target) {
        true => None,
        false => Folder::built_in(slug),
    };
    let starts = match &built_in {
        Some(folder) => load(folder)?.starts(),
        None => None,
    };
    if let Some(starts) = starts {
        return allow(machine, target, &starts.name, pinned);
    }
    if pinned.is_some() {
        return Err(CliError::new(
            "no_program",
            "--program names the program a provider is read with, and this one is read over https.",
            "Leave --program out.",
        )
        .with_exit(Exit::Validation));
    }
    if let Some(folder) = built_in {
        let title = load(&folder)?.title;
        return Ok(Report::new(
            json!({ "provider": target, "allowed": true, "builtIn": true }),
            format!("{title} comes with penv and is read over https. There is nothing to add."),
        ));
    }
    let at = machine.cwd.join(target);
    if !at.is_dir() {
        return Err(CliError::new(
            "unknown_provider",
            format!(
                "penv has no provider named {}, and there is no folder there.",
                printable(target)
            ),
            "Run penv provider ls for the ones it has, or give the path of a folder.",
        ));
    }
    install(machine, &at, target)
}

/// Lets a provider start its program: a person here, or a pin in CI.
fn allow(
    machine: &Machine<'_>,
    word: &str,
    name: &str,
    pinned: Option<&str>,
) -> Result<Report, CliError> {
    let chosen = providers::find(word)?;
    let (spec, env) = (&chosen.spec, machine.env);
    let title = &spec.title;
    if machine.ci {
        return pin(machine, word, name, title, pinned);
    }
    let path = env.get("PATH").unwrap_or_default().as_ref();
    let repository = programs::repository(machine.cwd);
    let found = programs::find(title, name, path, &repository)?;
    let value = |name: &str| env.get(name).map(str::to_string);
    let described = programs::describe(spec, found.clone(), value);
    let lines = described.map(|it| it.lines()).unwrap_or_default();
    let replay = format!("penv provider add {word}");
    if !(machine.ask)(&lines, "Allow it on this machine?", &replay)? {
        return Err(declined());
    }
    let approval = programs::approve(&*machine.programs, word, &found, pinned)?;
    Ok(Report::new(
        json!({
            "provider": word, "allowed": true, "program": approval.program,
            "path": approval.path, "sha256": approval.sha256,
        }),
        format!("penv may start {name} for {title} on this machine, until that file changes."),
    ))
}

/// CI keeps nothing and asks no one: the hash is compared now, and again on
/// every start with the one in the job's environment.
fn pin(
    machine: &Machine<'_>,
    word: &str,
    name: &str,
    title: &str,
    flag: Option<&str>,
) -> Result<Report, CliError> {
    let kept = Pinned::here(title, machine.env);
    let given = match flag {
        Some(flag) => vec![flag.to_ascii_lowercase()],
        None => kept.pins.clone(),
    };
    if given.is_empty() {
        return Err(CliError::new(
            "confirmation_required",
            format!("{word} starts the program {name}, and in CI there is no person to allow it."),
            format!(
                "Set {PINS} to the sha256 of the {name} you trust, in the CI job's environment."
            ),
        )
        .with_exit(Exit::Confirmation));
    }
    let checked = Pinned {
        pins: given,
        repository: programs::repository(machine.cwd),
        ..Pinned::here(title, machine.env)
    };
    let approval = checked.approval(word, name)?;
    let sha256 = &approval.sha256;
    let allowed = kept.pins.contains(sha256);
    let mut json = json!({
        "provider": word, "allowed": allowed, "program": name,
        "path": approval.path, "sha256": sha256,
    });
    let text = if allowed {
        format!("{name} is the program {PINS} names. penv checks it again before each start.")
    } else {
        let next = format!("Set {PINS}={sha256} for the steps that run penv.");
        json["next"] = json!(next);
        format!("{name} is the program you named. CI keeps no approval. {next}")
    };
    Ok(Report::new(json, text))
}

/// Copies a private folder into penv's own configuration.
fn install(machine: &Machine<'_>, at: &Path, target: &str) -> Result<Report, CliError> {
    let refused = |code, message: String, fix: String| {
        Err(CliError::new(code, message, fix).with_exit(Exit::Validation))
    };
    let at = &at.canonicalize().unwrap_or_else(|_| at.to_path_buf());
    let folder = added::read(at)?;
    let slug = &folder.slug;
    if let Some(why) = bad_name(slug) {
        let slug = printable(slug);
        return refused(
            "field_invalid",
            format!("{slug}: {why}"),
            "Rename the folder.".into(),
        );
    }
    if Folder::built_in(slug).is_some() {
        return refused(
            "exists",
            format!("penv ships a provider named {slug}, and no other can take its place."),
            "Rename the folder.".into(),
        );
    }
    let test = format!("Run penv provider test {target} and fix what it lists.");
    let Ok(spec) = load(&folder) else {
        return refused("provider_invalid", format!("{slug} does not load."), test);
    };
    if spec.starts().is_some() {
        return refused(
            "unsupported",
            format!("{slug} starts a program, and only a provider penv ships may do that."),
            "Read the vendor over https, or propose the provider for penv itself.".into(),
        );
    }
    if !conformance::run(&folder).ok {
        return refused(
            "provider_invalid",
            format!("{slug} does not pass its own cases."),
            test,
        );
    }
    if machine.ci {
        return refused(
            "no_keychain",
            "A private provider is added by a person, on a machine with a keychain. Nothing was added."
                .into(),
            "In CI use a provider penv ships, or propose this one for penv itself.".into(),
        );
    }
    machine.added.usable()?;
    let replaces = machine.added.has(slug)?;
    let mut lines = describe(&spec, &folder, at, machine.env);
    if replaces {
        lines.push(format!(
            "It takes the place of the {slug} you added before."
        ));
    }
    let replay = format!("penv provider add {target}");
    if !(machine.ask)(&lines, "Add it on this machine?", &replay)? {
        return Err(declined());
    }
    let to = machine.added.add(&folder)?;
    let products = show(&spec, |_| false).providers;
    let lines: Vec<String> = products.into_iter().map(|one| one.schema_line).collect();
    let line = lines.join(" or ");
    let vars = |vars: &[penv_providers::Var]| -> Vec<String> {
        vars.iter().map(|var| var.env.clone()).collect()
    };
    Ok(Report::new(
        json!({
            "provider": slug, "added": true, "path": files::show(&to),
            "sha256": added::digest(&folder), "url": address(&spec),
            "credentials": vars(&spec.credentials), "settings": vars(&spec.settings),
        }),
        format!("{slug} is added. Its line in .env.schema: {line}"),
    ))
}

/// The root every request goes to, with `<ACME_ADDR>` where a variable chooses.
fn address(spec: &Spec) -> Value {
    let Some(url) = &spec.url else {
        return Value::Null;
    };
    let mut text = url.source();
    for var in &spec.settings {
        text = text.replace(
            &format!("{{{{ {} }}}}", var.name),
            &format!("<{}>", var.env),
        );
    }
    json!(text)
}

/// What a person reads before adding a folder.
fn describe(spec: &Spec, folder: &Folder, at: &Path, env: &Env) -> Vec<String> {
    let names: Vec<&str> = spec.credentials.iter().map(|v| v.env.as_str()).collect();
    let writes = spec.stores.iter().any(|store| !store.writes.is_empty());
    let mut lines = vec![
        format!(
            "{} is a private provider, read over https.",
            printable(&spec.title)
        ),
        format!("  folder   {}", printable(&files::show(at))),
        format!("  sha256   {}", added::digest(folder)),
        format!(
            "  asks     {}",
            printable(address(spec).as_str().unwrap_or_default())
        ),
        format!("  sends    {}", names.join(" ")),
    ];
    lines.extend(spec.settings.iter().map(|var| {
        let value = env.get(&var.env).filter(|value| !value.is_empty());
        let host = spec.url.as_ref().is_some_and(|url| url.uses(&var.name));
        let state = match (value, &var.default) {
            // A person has to see where requests go, and no other value.
            (Some(value), _) if host => format!("={}", printable(value)),
            (Some(_), _) => " is set".to_string(),
            (None, Some(default)) => format!(" is not set: {}", printable(default)),
            (None, None) => " is not set".to_string(),
        };
        format!("  setting  {}{state}", var.env)
    }));
    let can = if writes { "read and write" } else { "read" };
    lines.push(format!("  can      {can}"));
    lines.extend(
        [
            "penv keeps a copy. A later change to the folder has no effect until you add it again.",
            "Any repository you run penv in can ask it for any address.",
        ]
        .map(String::from),
    );
    lines
}

pub fn rm(machine: &Machine<'_>, word: &str) -> Result<Report, CliError> {
    let slug = word.split('.').next().unwrap_or_default();
    let built_in = Folder::built_in(slug).is_some();
    let kept = machine.programs.get(word).unwrap_or_default().is_some();
    let copied = machine.added.has(slug)?;
    if !kept && !copied {
        let word = printable(word);
        return Err(CliError::new(
            "nothing_to_remove",
            match built_in {
                true => format!("{word} comes with penv, and nothing was allowed for it here."),
                false => format!("no provider named {word} was added here."),
            },
            "Run penv provider ls for the ones there are.",
        ));
    }
    let question = match kept {
        true => format!("Take back what {word} may start?"),
        false => format!("Remove {slug} from this machine?"),
    };
    if !(machine.ask)(&[], &question, &format!("penv provider rm {word}"))? {
        return Err(declined());
    }
    if kept {
        programs::forget(&*machine.programs, word)?;
    }
    if copied {
        machine.added.remove(slug)?;
    }
    Ok(Report::new(
        json!({ "removed": word }),
        match kept {
            true => format!("penv no longer starts a program for {word}."),
            false => format!("removed {slug}"),
        },
    ))
}
