use penv_providers::conformance::{Report, run, run_with};
use penv_providers::{BUILT_IN, Diagnostic, Folder, scaffold};

#[test]
fn every_embedded_folder_passes() {
    assert!(!BUILT_IN.is_empty());
    for built_in in BUILT_IN {
        let report = run(&built_in.folder());
        assert!(report.ok, "{}: {report:#?}", built_in.slug);
    }
}

#[test]
fn a_report_is_the_same_whatever_the_values() {
    for built_in in BUILT_IN {
        let folder = built_in.folder();
        assert_eq!(run_with(&folder, 1), run_with(&folder, 2));
    }
}

/// A built-in folder with one file changed: every `from` must be there.
fn broken(slug: &str, path: &str, edits: &[(&str, &str)]) -> (Folder, Report) {
    let mut folder = Folder::built_in(slug).unwrap();
    let (_, text) = folder.files.iter_mut().find(|(p, _)| p == path).unwrap();
    for (from, to) in edits {
        assert!(text.contains(from), "{path} has no {from}");
        *text = text.replacen(from, to, 1);
    }
    let report = run_with(&folder, 7);
    (folder, report)
}

/// The one diagnostic of that code, which must stand on the line holding `text`.
fn at<'r>(
    (folder, report): &'r (Folder, Report),
    code: &str,
    path: &str,
    text: &str,
) -> &'r Diagnostic {
    assert!(!report.ok);
    let found = report.diagnostics.iter().find(|d| d.code == code);
    let found = found.unwrap_or_else(|| panic!("no {code} in {report:#?}"));
    assert_eq!(found.file, path, "{found:#?}");
    let line = folder.file(path).unwrap().lines().nth(found.at.line - 1);
    assert!(line.unwrap().contains(text), "{line:?} {found:#?}");
    assert!(report.next.contains(&report.diagnostics[0].file));
    found
}

const TOML: &str = "provider.toml";
const READ: &str = "cases/read.toml";

#[test]
fn a_syntax_error_names_its_line() {
    let run = broken(
        "doppler",
        TOML,
        &[("VariablesAt = \"/secrets/*\"", "VariablesAt = /secrets")],
    );
    at(&run, "toml_invalid", TOML, "VariablesAt = /secrets");
    let run = broken("doppler", READ, &[("Status = 200", "Status = ")]);
    at(&run, "toml_invalid", READ, "Status =");
}

#[test]
fn an_unknown_field_names_its_line_and_the_ones_there_are() {
    let run = broken("doppler", TOML, &[("ValueAt = ", "VlaueAt = ")]);
    let found = at(&run, "unknown_field", TOML, "VlaueAt");
    assert_eq!(found.at.column, 1);
    assert!(found.fix.contains("ValueAt"));
    let run = broken("doppler", READ, &[("Status", "code = 1\nStatus")]);
    at(&run, "unknown_field", READ, "code = 1");
}

#[test]
fn a_missing_field_names_its_table() {
    let run = broken(
        "doppler",
        TOML,
        &[("\"DOPPLER_TOKEN\"", "{ Optional = true }")],
    );
    at(&run, "field_missing", TOML, "token = ");
    let run = broken("aws-sm", TOML, &[("region = \"AWS", "place = \"AWS")]);
    at(&run, "field_missing", TOML, "SignWith = ");
    let run = broken(
        "onepassword",
        TOML,
        &[("Capture = { vault_id = \"/*/id\" }", "")],
    );
    at(&run, "field_missing", TOML, "[[Read]]");
}

#[test]
fn a_url_the_address_or_a_plain_host_could_steer_is_invalid() {
    for url in [
        "http://api.doppler.com",
        "https://{{ project }}.doppler.com",
        "https://api.doppler.com/{{ project }}",
        "https://api.{{ project }}",
        "https://user@api.doppler.com",
    ] {
        let run = broken("doppler", TOML, &[("https://api.doppler.com", url)]);
        at(&run, "field_invalid", TOML, "Url = ");
    }
    let run = broken(
        "aws-sm",
        TOML,
        &[("{{ region }}.amazonaws.com", "{{ region }}.com")],
    );
    at(&run, "field_invalid", TOML, "Url = ");
}

#[test]
fn a_request_is_a_path_and_never_a_url() {
    let run = broken(
        "doppler",
        TOML,
        &[("GET /v3", "GET https://evil.example/v3")],
    );
    at(&run, "field_invalid", TOML, "Request = ");
}

#[test]
fn a_name_that_means_nothing_or_is_never_used_is_reported() {
    let run = broken("doppler", TOML, &[("{{ project }}", "{{ porject }}")]);
    let found = at(&run, "unknown_name", TOML, "porject");
    assert!(found.message.contains("porject"));
    let run = broken(
        "vault",
        TOML,
        &[(", X-Vault-Namespace = \"{{ namespace }}\"", "")],
    );
    at(&run, "unknown_name", TOML, "namespace = ");
    let run = broken(
        "doppler",
        READ,
        &[("{{ decoy.DATABASE }}", "{{ real.DATABASE }}")],
    );
    at(&run, "unknown_name", READ, "real.DATABASE");
}

#[test]
fn a_credential_goes_in_headers_only_and_never_as_a_literal() {
    let run = broken(
        "doppler",
        TOML,
        &[("&config=", "&token={{ token }}&config=")],
    );
    at(&run, "credential_placement", TOML, "&token=");
    let run = broken(
        "aws-sm",
        TOML,
        &[("MaxResults = 20", "Id = \"{{ access_key_id }}\"")],
    );
    at(&run, "credential_placement", TOML, "Body = ");
    let run = broken("vault", TOML, &[("\"{{ addr }}\"", "\"{{ token }}\"")]);
    at(&run, "credential_placement", TOML, "Url = ");
    let run = broken("doppler", TOML, &[("{{ token }}", "dp.st.FAKE")]);
    let found = at(&run, "credential_placement", TOML, "dp.st.FAKE");
    assert!(!format!("{found:?}").contains("dp.st.FAKE"));
    let run = broken("vault", TOML, &[("\"VAULT_ADDR\"", "\"GITHUB_TOKEN\"")]);
    at(&run, "credential_placement", TOML, "addr = ");
}

#[test]
fn a_script_in_the_folder_is_refused() {
    let mut folder = Folder::built_in("doppler").unwrap();
    folder.files.push(("hook.sh".into(), "echo".into()));
    let run = (folder.clone(), run_with(&folder, 7));
    at(&run, "unexpected_file", "hook.sh", "echo");
}

#[test]
fn the_wrong_field_is_named_with_the_right_one() {
    let run = broken("doppler", TOML, &[("\"/computed\"", "\"/raw\"")]);
    let found = at(&run, "value_is_decoy", TOML, "ValueAt = \"/raw\"");
    assert_eq!(found.fix, "Set ValueAt = \"/computed\".");
    let evidence = found.evidence.as_ref().unwrap();
    assert_eq!(evidence["read"], "/secrets/DATABASE/raw");
    assert_eq!(evidence["found"], "/secrets/DATABASE/computed");
}

#[test]
fn a_value_that_is_not_where_the_file_points_is_missing() {
    let run = broken("doppler", TOML, &[("\"/computed\"", "\"/worth\"")]);
    let found = at(&run, "value_missing", TOML, "ValueAt = \"/worth\"");
    assert_eq!(found.fix, "Set ValueAt = \"/computed\".");
    let run = broken(
        "onepassword",
        TOML,
        &[("NameAt = \"/label\"", "NameAt = \"/type\"")],
    );
    let run = (
        run.0,
        Report {
            diagnostics: run.1.diagnostics,
            ..run.1
        },
    );
    at(&run, "outcome_mismatch", TOML, "NameAt = \"/type\"");
}

#[test]
fn a_key_the_case_does_not_expect_is_reported() {
    let run = broken(
        "doppler",
        READ,
        &[("\"DATABASE\", \"USER\"]", "\"DATABASE\"]")],
    );
    at(&run, "value_unexpected", READ, "[Expect]");
}

#[test]
fn a_value_escaped_once_too_often_is_altered() {
    let run = broken(
        "doppler",
        READ,
        &[("{{ fake.DATABASE }}", "{{ fake.DATABASE | json }}")],
    );
    at(&run, "value_altered", READ, "\"DATABASE\":");
}

#[test]
fn a_real_looking_value_is_refused_and_never_shown() {
    let run = broken("doppler", READ, &[("{{ fake.DATABASE }}", "hunter2FAKE")]);
    at(&run, "fixture_literal_value", READ, "hunter2FAKE");
    assert!(!format!("{:?}", run.1).contains("hunter2FAKE"));
    let run = broken("doppler", READ, &[("{{ fake.token }}", "dp.st.FAKE")]);
    at(&run, "fixture_literal_value", READ, "dp.st.FAKE");
    assert!(!format!("{:?}", run.1).contains("dp.st.FAKE"));
}

#[test]
fn a_different_request_names_the_field_and_both_sides() {
    let run = broken("doppler", TOML, &[("&config=", "&environment=")]);
    let found = at(&run, "request_mismatch", TOML, "Request = ");
    let evidence = found.evidence.as_ref().unwrap();
    assert!(evidence["wanted"].as_str().unwrap().contains("&config="));
    assert!(evidence["sent"].as_str().unwrap().contains("&environment="));

    let run = broken("doppler", TOML, &[("Bearer {{", "Token {{")]);
    let found = at(&run, "request_mismatch", TOML, "Authorization");
    assert_eq!(
        found.evidence.as_ref().unwrap()["sent"],
        "Token {{ fake.token }}"
    );
    let run = broken("aws-sm", TOML, &[("MaxResults = 20", "MaxResults = 5")]);
    at(&run, "request_mismatch", TOML, "Body = ");
    let run = broken("onepassword", TOML, &[("title eq", "name eq")]);
    at(&run, "request_mismatch", TOML, "/items?filter=");
    let run = broken(
        "vault",
        READ,
        &[(", x-vault-namespace = \"{{ fake.namespace }}\"", "")],
    );
    at(&run, "request_mismatch", READ, "[[Exchange]]");
}

#[test]
fn an_unmapped_error_code_points_at_the_errors() {
    let run = broken("aws-sm", TOML, &[("InvalidClientTokenId = \"auth\"\n", "")]);
    let found = at(&run, "outcome_mismatch", TOML, "[Errors]");
    assert_eq!(found.case.as_deref(), Some("auth_refused"));
    assert_eq!(found.evidence.as_ref().unwrap()["got"], "denied");
    // Without FailIfFound, a failed secret would look like an empty environment.
    let run = broken("aws-sm", TOML, &[("FailIfFound = ", "# ")]);
    at(&run, "outcome_mismatch", TOML, "Request = \"POST /\"");
}

#[test]
fn a_value_read_as_a_name_is_a_leak() {
    let run = broken("onepassword", TOML, &[("\"/label\"", "\"/value\"")]);
    // The row with no value has no name either, so the read stops before names are kept.
    at(&run, "outcome_mismatch", TOML, "NameAt = \"/value\"");
    let mut folder = run.0;
    let (_, read) = folder.files.iter_mut().find(|(p, _)| p == READ).unwrap();
    *read = read.replace("\"label\": \"UNFILLED\"", "\"value\": \"UNFILLED\"");
    let run = (folder.clone(), run_with(&folder, 7));
    at(&run, "value_leaked", TOML, "NameAt = \"/value\"");
}

#[test]
fn a_case_that_proves_nothing_is_invalid() {
    let run = broken(
        "doppler",
        "cases/auth_refused.toml",
        &[("\"auth\"", "\"not_found\"")],
    );
    at(&run, "case_invalid", "cases/auth_refused.toml", "[Expect]");
    let run = broken(
        "doppler",
        READ,
        &[("[\"DATABASE\"", "[\"ELSEWHERE\", \"DATABASE\"")],
    );
    at(&run, "case_invalid", READ, "[Expect]");
}

#[test]
fn a_required_case_that_is_absent_is_missing() {
    let mut folder = Folder::built_in("aws-sm").unwrap();
    folder
        .files
        .retain(|(path, _)| path != "cases/paged.toml" && path != READ);
    let report = run(&folder);
    assert!(!report.ok);
    assert_eq!(report.missing[..2], ["read", "paged"]);
}

#[test]
fn a_new_folder_fails_only_until_its_sources_are_named() {
    let mut folder = scaffold("acme-vault");
    let report = run(&folder);
    assert_eq!(report.diagnostics.len(), 4);
    assert!(
        report
            .diagnostics
            .iter()
            .all(|d| d.code == "field_invalid" && d.at.line == 1)
    );
    for (_, text) in &mut folder.files {
        *text = text.replace(
            "TODO: the vendor docs page with this response, or assumed",
            "assumed",
        );
    }
    let report = run(&folder);
    assert!(report.ok, "{report:#?}");
    assert_eq!(report.assumed.len(), 4);
}

#[test]
fn no_edit_of_a_folder_stops_the_runner() {
    for built_in in BUILT_IN {
        let folder = built_in.folder();
        for (i, (_, text)) in folder.files.iter().enumerate() {
            for cut in 0..text.lines().count() {
                // One case at a time beside the definition: all of them take minutes.
                let mut edited = folder.clone();
                let kept = text.lines().enumerate().filter(|(n, _)| *n != cut);
                edited.files[i].1 = kept.map(|(_, line)| format!("{line}\n")).collect();
                let path = edited.files[i].0.clone();
                if path != TOML {
                    edited.files.retain(|(p, _)| *p == path || p == TOML);
                }
                let report = run_with(&edited, 7);
                assert_eq!(report.ok, report.next.starts_with("Run the four"));
            }
        }
    }
    let run = broken("doppler", TOML, &[("[[Read]]", "Read = []\n[Other]")]);
    assert!(!run.1.ok);
}

const TWO: &str = r#"Title = "Acme"
Url = "https://api.acme.example"
Headers = { Authorization = "Bearer {{ token }}" }

[Credential]
token = "ACME_TOKEN"

[[Store]]
Name = "workers"
Type = "secrets"

[[Store.Read]]
Request = "GET /w/{{ project }}/{{ environment }}"
VariablesAt = "/vars/*"
NameAt = "/name"
KeepIf = { "/type" = "secret" }
ValueAt = "withheld"
NextPage = "none"

[[Store]]
Name = "workers"
Type = "variables"

[[Store.Read]]
Request = "GET /w/{{ project }}/{{ environment }}"
VariablesAt = "/vars/*"
NameAt = "/name"
KeepIf = { "/type" = "plain" }
ValueAt = "/text"
NextPage = "none"

[[Store]]
Name = "pages"
Type = "variables"

[[Store.Read]]
Request = "GET /p/{{ project }}/{{ environment }}?page={{ next_page }}"
VariablesAt = "/vars/*"
NextPage = "numbered"
"#;

fn exchange(request: &str, status: u16, body: &str) -> String {
    format!(
        "\n[[Exchange]]\nRequest = \"GET {request}\"\nHeaders = {{ authorization = \"Bearer {{{{ fake.token }}}}\" }}\nStatus = {status}\nResponse = '''{body}'''\n"
    )
}

/// Every case of [`TWO`]: each product has its own.
fn two() -> Folder {
    let page = "Source = \"https://docs.acme.example/vars\"\n";
    let mut files = vec![("provider.toml".to_string(), TWO.to_string())];
    for (name, at) in [
        ("workers", "/w/api/production"),
        ("pages", "/p/api/production"),
    ] {
        let head = format!("{page}Name = \"{name}\"\n");
        for (case, status, outcome) in [
            ("auth_refused", 401, "auth"),
            ("env_refused", 403, "denied"),
            ("unknown_address", 404, "not_found"),
        ] {
            let body = exchange(at, status, "{}");
            files.push((
                format!("cases/{name}_{case}.toml"),
                format!("{head}{body}\n[Expect]\nOutcome = \"{outcome}\"\n"),
            ));
        }
    }
    let workers = exchange(
        "/w/api/production",
        200,
        r#"{"vars":[{"name":"KEY","type":"secret","note":"{{ decoy.KEY }}"},
{"name":"MODE","type":"plain","text":"{{ fake.MODE }}"}]}"#,
    );
    files.push((
        "cases/workers_read.toml".into(),
        format!(
            "{page}Name = \"workers\"\n{workers}\n[Expect]\nValues = [\"MODE\"]\nWithheld = [\"KEY\"]\n"
        ),
    ));
    let first = exchange("/p/api/production", 200, r#"{"vars":{"A":"{{ fake.A }}"}}"#);
    let second = exchange(
        "/p/api/production?page=2",
        200,
        r#"{"vars":{"B":"{{ fake.B }}"}}"#,
    );
    let none = |page: usize| {
        exchange(
            &format!("/p/api/production?page={page}"),
            200,
            r#"{"vars":{}}"#,
        )
    };
    let pages = |exchanges: String, values: &str| {
        format!("{page}Name = \"pages\"\n{exchanges}\n[Expect]\nValues = [{values}]\n")
    };
    let once = format!("{first}{}", none(2));
    let whole = format!("{first}{second}{}", none(3));
    files.push((
        "cases/pages_read.toml".into(),
        pages(once.repeat(2), "\"A\""),
    ));
    files.push((
        "cases/pages_paged.toml".into(),
        pages(whole.repeat(2), "\"A\", \"B\""),
    ));
    Folder {
        slug: "acme".into(),
        files,
    }
}

/// [`two`] with one edit to one file.
fn edited(path: &str, from: &str, to: &str) -> Report {
    let mut folder = two();
    let (_, text) = folder.files.iter_mut().find(|(p, _)| p == path).unwrap();
    assert!(text.contains(from), "{path} has no {from}");
    *text = text.replacen(from, to, 1);
    run_with(&folder, 7)
}

#[test]
fn each_product_of_a_folder_has_its_own_cases() {
    let report = run_with(&two(), 7);
    assert!(report.ok, "{report:#?}");
    assert_eq!(report.cases.passed, 9);
    assert_eq!(report.paging["Store.2.Read.0"], "numbered");

    let mut folder = two();
    folder
        .files
        .retain(|(path, _)| path != "cases/pages_paged.toml");
    assert_eq!(run_with(&folder, 7).missing, ["pages_paged"]);

    let read = "cases/workers_read.toml";
    for (from, to, code, says) in [
        ("Name = \"workers\"\n", "", "case_invalid", "which stores"),
        ("\"workers\"", "\"kv\"", "case_invalid", "which stores"),
        ("\nWithheld = [\"KEY\"]", "", "", "KEY"),
        ("Withheld", "Unset", "", "KEY is withheld"),
        ("Values = [\"MODE\"]\n", "", "", "MODE"),
    ] {
        let report = edited(read, from, to);
        let found = report.diagnostics.iter();
        let found = found
            .filter(|d| (code.is_empty() || d.code == code) && d.message.contains(says))
            .count();
        assert!(found > 0, "{from} -> {to}: {report:#?}");
    }
    // A store that says it hides its values must not be pointed at them.
    let shown = edited(TOML, "ValueAt = \"withheld\"", "ValueAt = \"/note\"");
    assert!(!shown.ok);
    // The second full read of a numbered list is part of the case.
    let once = two();
    let (_, text) = (once.files.iter())
        .find(|(p, _)| p == "cases/pages_read.toml")
        .unwrap();
    let tail = text.rfind("\n[[Exchange]]").unwrap();
    let end = text.find("\n[Expect]").unwrap();
    let report = edited("cases/pages_read.toml", &text[tail..end], "");
    assert!(!report.ok);
}

#[test]
fn a_value_in_a_url_is_a_leak() {
    let toml = r#"Title = "Acme"
Url = "https://api.acme.example"
Headers = { Authorization = "Bearer {{ token }}" }

[Credential]
token = "ACME_TOKEN"

[[Read]]
Request = "GET /{{ project }}/{{ environment }}"
VariablesAt = "/vars/*"
NameAt = "/name"
Capture = { var_id = "/note" }
NextPage = "none"

[[Read]]
Request = "GET /var/{{ var_id }}"
ValueAt = "/value"
"#;
    let list = exchange(
        "/api/production",
        200,
        r#"{"vars":[{"name":"KEY","note":"{{ fake.KEY }}"}]}"#,
    );
    let one = exchange("/var/{{ fake.KEY }}", 200, r#"{"value":"{{ fake.KEY }}"}"#);
    let folder = Folder {
        slug: "acme".into(),
        files: vec![
            (TOML.into(), toml.into()),
            (
                READ.into(),
                format!("Source = \"assumed\"\n{list}{one}\n[Expect]\nValues = [\"KEY\"]\n"),
            ),
        ],
    };
    let report = run_with(&folder, 7);
    let leak = report.diagnostics.iter().find(|d| d.code == "value_leaked");
    assert!(
        leak.is_some_and(|d| d.message.contains("URL")),
        "{report:#?}"
    );
}

#[test]
fn a_step_that_no_case_sends_is_reported() {
    let mut folder = Folder::built_in("gitlab-ci").unwrap();
    let all = folder.files.clone();
    folder
        .files
        .retain(|(path, _)| path != "cases/unset_variable.toml");
    let report = run_with(&folder, 7);
    let codes: Vec<_> = report.diagnostics.iter().map(|d| d.code).collect();
    assert_eq!(codes, ["step_unused"], "{report:#?}");
    let line = report.diagnostics[0].at.line;
    let toml = folder.file(TOML).unwrap().lines().skip(line - 1);
    assert!(toml.take(3).any(|line| line.contains("DELETE")));
    folder.files = all;
    assert!(run_with(&folder, 7).ok);
}

#[test]
fn a_json_body_goes_out_typed_unless_the_file_says_how() {
    // Vercel's file and cases name no Content-Type; one that is wrong is reported.
    let write = "cases/write.toml";
    let token = "Bearer {{ fake.token }}\"";
    let typed = |kind: &str| format!("{token}, content-type = \"{kind}\"");
    let (_, right) = broken("vercel", write, &[(token, &typed("application/json"))]);
    assert!(right.ok, "{right:#?}");
    let run = broken("vercel", write, &[(token, &typed("text/plain"))]);
    let found = at(&run, "request_mismatch", TOML, "Headers");
    assert_eq!(found.evidence.as_ref().unwrap()["sent"], "application/json");
    // The file's own type stays, and a request with no body has none.
    let run = broken("aws-sm", TOML, &[("x-amz-json-1.1", "json")]);
    let found = at(&run, "request_mismatch", TOML, "Headers = ");
    assert_eq!(
        found.evidence.as_ref().unwrap()["field"],
        "headers.content-type"
    );
    let run = broken("doppler", READ, &[(token, &typed("application/json"))]);
    let found = at(&run, "request_mismatch", TOML, "Headers = ");
    assert!(found.evidence.as_ref().unwrap()["sent"].is_null());
}
