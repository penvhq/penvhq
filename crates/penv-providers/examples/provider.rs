//! A stand-in for the future `penv provider` commands. It sends nothing and
//! reads no value, so an agent can run it.

use std::path::Path;
use std::process::ExitCode;

use penv_providers::{BUILT_IN, Folder, Spec, conformance, scaffold, show};
use serde_json::{Value, json};

const USAGE: &str = "provider ls | show <slug> | new <slug> | test <slug|dir>";

/// JSON for stdout, or a refusal for stderr with its exit code.
type Answer = Result<(Value, u8), Value>;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let answer = match args.as_slice() {
        ["ls"] => ls(),
        ["show", slug] => shown(slug),
        ["new", slug] => new(slug),
        [_, ..] if args.contains(&"--live") => Err(refusal(
            "unsupported",
            "This prototype has no network transport.",
            "Run test without --live.",
        )),
        ["test", target] => test(target),
        _ => Err(refusal("usage", "That is not a provider command.", USAGE)),
    };
    match answer {
        Ok((value, exit)) => {
            println!("{value:#}");
            ExitCode::from(exit)
        }
        Err(value) => {
            eprintln!("{value:#}");
            ExitCode::from(1)
        }
    }
}

fn refusal(error: &str, message: &str, fix: &str) -> Value {
    json!({"error": error, "message": message, "fix": fix})
}

fn ls() -> Answer {
    let providers: Vec<_> = BUILT_IN
        .iter()
        .map(|built_in| match spec(&built_in.folder()) {
            Ok(spec) => json!({
                "slug": spec.slug,
                "name": spec.name,
                "capabilities": spec.capabilities(),
                "loads": true,
            }),
            Err(_) => json!({"slug": built_in.slug, "loads": false}),
        })
        .collect();
    Ok((json!({"providers": providers}), 0))
}

fn shown(slug: &str) -> Answer {
    let folder = Folder::built_in(slug).ok_or_else(|| unknown(slug))?;
    let spec = spec(&folder)?;
    let present = |env: &str| std::env::var_os(env).is_some_and(|value| !value.is_empty());
    let shown = serde_json::to_value(show(&spec, present)).expect("plain data");
    Ok((shown, 0))
}

fn spec(folder: &Folder) -> Result<Spec, Value> {
    let text = folder.file("provider.toml").unwrap_or_default();
    Spec::parse(&folder.slug, text).map_err(|_| {
        refusal(
            "provider_invalid",
            &format!("The definition of {} does not load.", folder.slug),
            &format!("Run test {}.", folder.slug),
        )
    })
}

fn unknown(slug: &str) -> Value {
    refusal(
        "unknown_provider",
        &format!("penv has no provider named {slug}."),
        "Run ls for the ones it has.",
    )
}

fn new(slug: &str) -> Answer {
    let shaped = slug.starts_with(|c: char| c.is_ascii_lowercase())
        && !slug.starts_with("penv")
        && slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !shaped {
        return Err(refusal(
            "field_invalid",
            "A slug is lowercase letters, digits and dashes, and does not start with penv.",
            "Choose a slug such as acme-vault.",
        ));
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("providers")
        .join(slug);
    if root.exists() {
        return Err(refusal(
            "exists",
            &format!("{} is already there.", root.display()),
            &format!("Edit it, then run test {slug}."),
        ));
    }
    let mut created = Vec::new();
    for (path, text) in scaffold(slug).files {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a folder"))
            .and_then(|()| std::fs::write(&path, text))
            .map_err(|e| disk(&path, &e))?;
        created.push(path.display().to_string());
    }
    let next = "Fill cases/read.toml from the vendor's docs, then provider.toml.";
    Ok((json!({"created": created, "next": next}), 0))
}

/// A built-in by slug, or a folder by path. Testing a folder installs nothing.
fn test(target: &str) -> Answer {
    let folder = match Folder::built_in(target) {
        Some(folder) => folder,
        None if Path::new(target).is_dir() => from_disk(Path::new(target))?,
        None => return Err(unknown(target)),
    };
    let report = conformance::run(&folder);
    let exit = if report.ok { 0 } else { 3 };
    Ok((serde_json::to_value(report).expect("plain data"), exit))
}

fn from_disk(root: &Path) -> Result<Folder, Value> {
    let root = root.canonicalize().map_err(|e| disk(root, &e))?;
    let slug = root.file_name().map(|name| name.to_string_lossy().into());
    let mut files = Vec::new();
    walk(&root, "", &mut files)?;
    files.sort();
    Ok(Folder {
        slug: slug.unwrap_or_default(),
        files,
    })
}

fn walk(dir: &Path, prefix: &str, files: &mut Vec<(String, String)>) -> Result<(), Value> {
    for entry in std::fs::read_dir(dir).map_err(|e| disk(dir, &e))? {
        let entry = entry.map_err(|e| disk(dir, &e))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let kind = entry.file_type().map_err(|e| disk(&path, &e))?;
        if kind.is_symlink() {
            return Err(refusal(
                "symlink",
                &format!("{} is a link.", path.display()),
                "Copy the file into the folder.",
            ));
        }
        if kind.is_dir() {
            walk(&path, &format!("{prefix}{name}/"), files)?;
        } else {
            let text = std::fs::read_to_string(&path).map_err(|e| disk(&path, &e))?;
            files.push((format!("{prefix}{name}"), text));
        }
    }
    Ok(())
}

fn disk(path: &Path, error: &std::io::Error) -> Value {
    refusal(
        "io",
        &format!("{}: {error}", path.display()),
        "Check the path and its permissions.",
    )
}
