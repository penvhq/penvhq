//! Edits of the shipped folders' write cases, and what conformance says of each.

use penv_providers::Folder;
use penv_providers::conformance::{Report, run_with};

fn folder(slug: &str) -> Folder {
    Folder::built_in(slug).unwrap()
}

/// Without what only the folder's own reads have to prove.
fn missing(report: &Report) -> Vec<&str> {
    let writes = ["write", "unset", "conflict"];
    let names = report.missing.iter().map(String::as_str);
    names
        .filter(|name| writes.iter().any(|word| name.contains(word)))
        .collect()
}

/// The codes and messages after one edit, which must be there to make.
fn edited(slug: &str, path: &str, from: &str, to: &str) -> Vec<String> {
    let mut folder = folder(slug);
    let (_, text) = folder.files.iter_mut().find(|(p, _)| p == path).unwrap();
    assert!(text.contains(from), "{path} has no {from}");
    *text = text.replacen(from, to, 1);
    let report = run_with(&folder, 7);
    // What every value ends in: no diagnostic shows one.
    assert!(!format!("{report:?}").contains("$x\\\\"), "{report:?}");
    let found = report.diagnostics.iter();
    found
        .map(|d| format!("{} {}: {} {:?}", d.file, d.code, d.message, d.evidence))
        .collect()
}

#[test]
fn a_write_that_differs_from_its_case_is_reported() {
    let toml = "provider.toml";
    for (slug, path, from, to, wants) in [
        // The file is wrong.
        (
            "github-actions",
            toml,
            "EncryptWith = \"sealed-box\"",
            "",
            "The body is not the one",
        ),
        (
            "vault",
            toml,
            "cas = \"{{ version }}\"",
            "cas = \"{{ version }}\", note = 0",
            "The body is not the one",
        ),
        (
            "doppler",
            toml,
            "RefuseValuesWith = \"${\"",
            "RefuseValuesWith = \"$x\"",
            "Accepted is not",
        ),
        (
            "infisical",
            toml,
            "\nFailIfFound = \"/approval\"",
            "",
            "Outcome is not",
        ),
        (
            "aws-sm",
            toml,
            "OnlyIf = \"document_missing\"\n",
            "",
            "does not send {{ version }}",
        ),
        (
            "aws-sm",
            toml,
            "X-Amz-Target = \"secretsmanager.CreateSecret\"",
            "X-Amz-Target = \"secretsmanager.PutSecretValue\"",
            "x-amz-target header is not",
        ),
        (
            "cloudflare",
            toml,
            "\"plain_text\", value",
            "\"text\", value",
            "The body is not the one",
        ),
        (
            "vercel",
            toml,
            "env/{{ entry_id }}?slug={{ org }}\"\nBody",
            "env/{{ env_id }}?slug={{ org }}\"\nBody",
            "The request is not the one",
        ),
        // The case is.
        (
            "vault",
            "cases/conflict.toml",
            "Outcome = \"conflict\"",
            "Outcome = \"denied\"",
            "Outcome is not",
        ),
        (
            "vault",
            "cases/write.toml",
            "Accepted = [\"DATABASE_URL\", \"STRIPE_KEY\"]",
            "Accepted = [\"STRIPE_KEY\"]",
            "Accepted is not",
        ),
        (
            "vault",
            "cases/write.toml",
            "Accepted",
            "Refused",
            "does not prove",
        ),
        (
            "vault",
            "cases/write_new.toml",
            "Set = ",
            "Existing = [\"DATABASE_URL\"]\nSet = ",
            "does not prove",
        ),
        (
            "aws-sm",
            "cases/conflict.toml",
            "Pending = true",
            "",
            "Pending is not",
        ),
        (
            "aws-sm",
            "cases/conflict.toml",
            "Pending = true",
            "Pending = 1",
            "not true or false",
        ),
        (
            "doppler",
            "cases/unset.toml",
            "Accepted = [\"OLD_TOKEN\"]",
            "Accepted = [\"X\"]",
            "says something of X",
        ),
        (
            "github-actions",
            "cases/write_new.toml",
            "Existing = { variables",
            "Existing = { others",
            "is not a field of Existing",
        ),
        (
            "github-actions",
            "cases/unset.toml",
            "{ secrets = [\"OLD_TOKEN\"] }",
            "[\"OLD_TOKEN\"]",
            "which store holds",
        ),
        (
            "github-actions",
            "cases/write_new.toml",
            "NotSensitive = [",
            "NotSensitive = [\"X\", ",
            "NotSensitive holds X",
        ),
        (
            "doppler",
            "cases/write_refused.toml",
            "Outcome = \"denied\"",
            "Outcome = \"no\"",
            "not one penv knows",
        ),
    ] {
        let found = edited(slug, path, from, to);
        assert!(
            found.iter().any(|d| d.contains(wants)),
            "{slug} {from}: {found:#?}"
        );
    }
}

#[test]
fn a_folder_that_writes_needs_the_cases_that_prove_it() {
    let mut vault = folder("vault");
    vault
        .files
        .retain(|(path, _)| !(path.contains("write") || path.contains("conflict")));
    let report = run_with(&vault, 7);
    assert_eq!(
        missing(&report),
        ["write", "write_refused", "write_new", "conflict"]
    );
    let mut vercel = folder("vercel");
    vercel.files.retain(|(path, _)| !path.starts_with("cases/"));
    let report = run_with(&vercel, 7);
    let wants = [
        "write",
        "write_refused",
        "unset",
        "write_new",
        "write_partial",
        "write_held",
    ];
    assert_eq!(missing(&report), wants);
}

#[test]
fn no_line_left_out_stops_the_runner() {
    for slug in ["aws-sm", "github-actions", "vercel"] {
        let whole = folder(slug);
        for (path, text) in &whole.files {
            if !path.contains("write") && !path.contains("unset") && !path.contains("conflict") {
                continue;
            }
            for line in 0..text.lines().count() {
                let toml = whole.file("provider.toml").unwrap().to_string();
                let mut folder = Folder {
                    slug: whole.slug.clone(),
                    files: vec![
                        ("provider.toml".into(), toml),
                        (path.clone(), String::new()),
                    ],
                };
                let kept = text.lines().enumerate().filter(|(n, _)| *n != line);
                folder.files[1].1 = kept.map(|(_, text)| format!("{text}\n")).collect();
                run_with(&folder, 7);
            }
        }
    }
}
