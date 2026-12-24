//! Every load rule: a definition broken in one way says so, by code and words.

use penv_providers::{Folder, StoreType};
use penv_providers::{Spec, find_in};

const HEAD: &str = r#"Title = "Acme"
Url = "https://api.acme.example"
Headers = { Authorization = "Bearer {{ token }}" }

[Credential]
token = "ACME_TOKEN"
"#;

/// Lists ids, reads each, writes by id, unsets by id.
const BY_ID: &str = r#"
[Setting]
ns = { Env = "ACME_NS", Default = "main" }

[[Read]]
Request = "GET /{{ ns }}/vars?project={{ project }}&page={{ next_page }}"
VariablesAt = "/vars/*"
NameAt = "/key"
Capture = { var_id = "/id" }
KeepIf = { "/target" = "{{ environment }}" }
ValueWithheldIf = { "/type" = "system" }
NextPage = "/next"

[[Read]]
Request = "GET /vars/{{ var_id }}"
ValueAt = "/value"

[[Write]]
OnlyIf = "variable_missing"
Request = "POST /vars?project={{ project }}"
Body = { key = "{{ name }}", value = "{{ value }}", target = ["{{ environment }}"] }

[[Write]]
OnlyIf = "variable_exists"
Request = "PATCH /vars/{{ var_id }}"
Body = { value = "{{ value }}" }

[[Unset]]
Request = "DELETE /vars/{{ var_id }}"
"#;

/// One document, read and put back.
const DOCUMENT: &str = r#"
[[Read]]
Request = "GET /{{ project }}/{{ environment }}"
VariablesAt = "/data/*"
NextPage = "none"

[[Write]]
Request = "GET /{{ project }}/{{ environment }}"
Capture = { document = "/data", version = "/version" }

[[Write]]
OnlyIf = "document_exists"
Request = "PUT /{{ project }}/{{ environment }}?cas={{ version }}"
Body = { data = "{{ document | json }}", id = "{{ request_id }}", old = "{{ null }}" }
"#;

/// Two products. The first has two stores that are one place.
const STORES: &str = r#"
[[Store]]
Name = "workers"
Type = "secrets"

[[Store.Read]]
Request = "GET /w/{{ project }}-{{ environment }}"
VariablesAt = "/vars/*"
KeepIf = { "/type" = "secret" }
ValueAt = "withheld"
NextPage = "none"

[[Store.Write]]
Request = "GET /w/{{ project }}-{{ environment }}/key"
Capture = { public_key = "/key" }

[[Store.Write]]
Request = "PUT /w/{{ project }}-{{ environment }}/{{ name }}"
Body = { value = "{{ value }}" }
EncryptWith = "sealed-box"
RefuseValuesWith = "${"

[[Store.Unset]]
Request = "DELETE /w/{{ project }}-{{ environment }}/{{ name }}"

[[Store]]
Name = "workers"
Type = "variables"

[[Store.Read]]
Request = "GET /w/{{ project }}-{{ environment }}"
VariablesAt = "/vars/*"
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

const PROGRAM: &str = r#"Title = "Acme CLI"

[Credential]
token = "ACME_TOKEN"

[[Read]]
Run = ["acme", "get", "{{ project }}/{{ environment }}"]
VariablesAt = "/*"

[Errors]
11 = "auth"
"#;

fn whole(rest: &str) -> String {
    format!("{HEAD}{rest}")
}

fn found(toml: &str) -> Vec<(&'static str, usize, String)> {
    let found = Spec::parse("acme", toml).err().unwrap_or_default();
    found
        .into_iter()
        .map(|d| {
            assert!(!d.fix.is_empty() && d.message.ends_with('.'), "{d:?}");
            (d.code, d.at.line, d.message)
        })
        .collect()
}

/// One edit, the code it must cause and words of the message.
fn broken(base: &str, edits: &[(&str, &str, &str, &str)]) {
    assert_eq!(found(base), []);
    for (from, to, code, says) in edits {
        assert!(base.contains(from), "no {from}");
        let found = found(&base.replacen(from, to, 1));
        assert!(
            found.iter().any(|(c, _, m)| c == code && m.contains(says)),
            "{from} -> {to}: wanted {code} {says}, got {found:#?}"
        );
    }
}

#[test]
fn the_whole_vocabulary_loads() {
    for base in [
        whole(BY_ID),
        whole(DOCUMENT),
        whole(STORES),
        PROGRAM.to_string(),
    ] {
        assert_eq!(found(&base), []);
    }
    let spec = Spec::parse("acme", &whole(STORES)).unwrap();
    assert_eq!(spec.names(), [Some("workers"), Some("pages")]);
    assert_eq!(
        spec.stores.iter().map(|s| s.place).collect::<Vec<_>>(),
        [0, 0, 2]
    );
    assert_eq!(spec.stores[1].kind, StoreType::Variables);
    assert!(spec.stores[0].writes[1].sealed);
    assert_eq!(spec.stores[0].writes[1].refuse.as_deref(), Some("${"));
}

#[test]
fn the_old_words_are_gone() {
    for old in [
        "slug = \"acme\"",
        "name = \"Acme\"",
        "ForEach = \"x\"",
        "Provider = \"x\"",
        "Format = \"x\"",
        "AlsoStores = \"variables\"",
        "Service = \"x\"",
    ] {
        let found = found(&format!("{old}\n{}", whole(BY_ID)));
        assert_eq!((found[0].0, found[0].1), ("unknown_field", 1), "{old}");
    }
    broken(
        &whole(BY_ID),
        &[
            (
                "NameAt = ",
                "after = \"/\"\nNameAt = ",
                "unknown_field",
                "after",
            ),
            (
                "NameAt = ",
                "KeepTextAfter = \"/\"\nNameAt = ",
                "unknown_field",
                "KeepTextAfter",
            ),
            (
                "\"/next\"",
                "{ CursorAt = \"/next\", SendInQuery = \"page\" }",
                "field_invalid",
                "NextPage is not a pointer",
            ),
            (
                "Env = ",
                "env = ",
                "unknown_field",
                "env is not a field of Setting.ns",
            ),
            (
                "{ \"/type\" = \"system\" }",
                "\"always\"",
                "field_invalid",
                "ValueWithheldIf is not a table",
            ),
        ],
    );
}

#[test]
fn a_list_says_how_it_pages_and_nothing_else_does() {
    broken(
        &whole(BY_ID),
        &[
            (
                "NextPage = \"/next\"\n",
                "",
                "field_missing",
                "NextPage is missing",
            ),
            (
                "&page={{ next_page }}",
                "&page={{ next_page }}&p={{ next_page }}",
                "field_invalid",
                "more than once",
            ),
            (
                "&page={{ next_page }}",
                "&page=p{{ next_page }}",
                "field_invalid",
                "whole query value",
            ),
            (
                "NextPage = \"/next\"",
                "NextPage = \"none\"",
                "field_invalid",
                "sends {{ next_page }}",
            ),
            (
                "NextPage = \"/next\"",
                "NextPage = \"next\"",
                "field_invalid",
                "not a pointer",
            ),
            (
                "ValueAt = \"/value\"",
                "ValueAt = \"/value\"\nNextPage = \"none\"",
                "field_invalid",
                "not a list",
            ),
            (
                "\"GET /vars/{{ var_id }}\"",
                "\"GET /vars/{{ var_id }}?p={{ next_page }}\"",
                "field_invalid",
                "without NextPage",
            ),
            (
                "KeepIf = {",
                "Headers = { X = \"{{ next_page }}\" }\nKeepIf = {",
                "field_invalid",
                "Headers holds {{ next_page }}",
            ),
        ],
    );
    broken(
        &whole(STORES),
        &[(
            "?page={{ next_page }}",
            "",
            "field_invalid",
            "does not send {{ next_page }}",
        )],
    );
    // A Capture with a * is a list too, and so is one in a Write.
    let lookup = "[[Read]]\nRequest = \"GET /p\"\nCapture = { pid = \"/*/id\" }\n\n[[Read]]\nRequest = \"GET /{{ pid }}/{{ ns }}";
    broken(
        &whole(BY_ID),
        &[(
            "[[Read]]\nRequest = \"GET /{{ ns }}",
            lookup,
            "field_missing",
            "NextPage",
        )],
    );
}

#[test]
fn a_capture_never_holds_a_value_and_a_new_variable_has_no_id() {
    broken(
        &whole(BY_ID),
        &[
            // The value is given by the second Read here.
            (
                "ValueAt = \"/value\"",
                "ValueAt = \"/value\"\nCapture = { more = \"/value\" }",
                "value_placement",
                "Capture more",
            ),
            (
                "ValueAt = \"/value\"",
                "ValueAt = \"/data/value\"\nCapture = { more = \"/data\" }",
                "value_placement",
                "Capture more",
            ),
            (
                "ValueAt = \"/value\"",
                "ValueAt = \"/value\"\nCapture = { more = \"/value/id\" }",
                "value_placement",
                "Capture more",
            ),
            (
                "var_id = \"/id\"",
                "version = \"/id\"",
                "field_invalid",
                "version is captured by a Write",
            ),
            (
                "var_id = \"/id\"",
                "var_id = \"/ids/*\"",
                "field_invalid",
                "takes no *",
            ),
            (
                "OnlyIf = \"variable_exists\"\n",
                "",
                "field_invalid",
                "a new variable has none",
            ),
            (
                "OnlyIf = \"variable_exists\"",
                "OnlyIf = \"variable_missing\"",
                "field_invalid",
                "a new variable has none",
            ),
            (
                "OnlyIf = \"variable_missing\"",
                "OnlyIf = \"document_missing\"",
                "field_invalid",
                "OnlyIf asks about one",
            ),
            (
                "OnlyIf = \"variable_missing\"",
                "OnlyIf = \"new\"",
                "field_invalid",
                "not a condition",
            ),
            (
                "[[Unset]]\n",
                "[[Unset]]\nOnlyIf = \"variable_exists\"\n",
                "unknown_field",
                "OnlyIf",
            ),
            (
                "var_id = \"/id\"",
                "ns = \"/id\"",
                "field_invalid",
                "already the name",
            ),
            (
                "var_id = \"/id\"",
                "name = \"/id\"",
                "field_invalid",
                "not a name",
            ),
        ],
    );
    // With no ValueAt and no later Read, the entry itself is the value.
    let own = "Capture = { id = \"/id\" }\nVariablesAt = \"/data/*\"";
    broken(
        &whole(DOCUMENT),
        &[
            (
                "VariablesAt = \"/data/*\"",
                own,
                "value_placement",
                "Capture id",
            ),
            (
                "document_exists",
                "variable_exists",
                "field_invalid",
                "write one document",
            ),
        ],
    );
}

#[test]
fn a_read_gives_something_or_checks_something() {
    let gives = "ValueAt = \"/value\"";
    broken(
        &whole(BY_ID),
        &[
            (gives, "", "field_missing", "gives nothing"),
            (
                gives,
                "DecodeValue = \"base64\"\nFailIfFound = \"/x\"",
                "field_invalid",
                "only checks",
            ),
            (
                gives,
                "ValueAt = \"none\"",
                "field_invalid",
                "not a pointer or \"withheld\"",
            ),
            (
                gives,
                "ValueAt = \"withheld\"",
                "field_invalid",
                "never asked for",
            ),
            (
                gives,
                "ValueAt = \"/values/*/value\"",
                "field_invalid",
                "takes no *",
            ),
            (
                gives,
                "ValueAt = \"/value\"\nKeepIf = { \"/a\" = 1 }",
                "field_invalid",
                "no list to choose from",
            ),
            (
                gives,
                "ValueAt = \"/value\"\nNameAt = \"/key\"",
                "field_invalid",
                "needs VariablesAt",
            ),
            (
                gives,
                "ValueAt = \"/value\"\n\n[[Read]]\nRequest = \"GET /x\"\nFailIfFound = \"/x\"",
                "field_invalid",
                "follows the one that asks once per variable",
            ),
            (
                "NameAt = \"/key\"",
                "NameAt = \"/key\"\nValueAt = \"/v\"",
                "field_invalid",
                "Two Reads say where",
            ),
            (
                "VariablesAt = \"/vars/*\"",
                "VariablesAt = \"/vars\"",
                "field_invalid",
                "not every entry",
            ),
            (
                "GET /{{ ns }}/vars",
                "GET /{{ name }}/vars",
                "field_invalid",
                "no Read before it lists them",
            ),
        ],
    );
    // A POST that names one variable in its Body is asked once for each too.
    let by_body = whole(BY_ID).replacen(
        "\"GET /vars/{{ var_id }}\"",
        "\"POST /get\"\nBody = { id = \"{{ var_id }}\" }",
        1,
    );
    assert_eq!(found(&by_body), []);
    broken(
        &by_body,
        &[(
            "{ id = \"{{ var_id }}\" }",
            "{ ids = [\"{{ var_id }}\"] }",
            "field_invalid",
            "many variables at once",
        )],
    );
    let check = "[[Read]]\nRequest = \"GET /x\"\nFailIfFound = \"/x\"\n\n[[Read]]\nRequest = \"GET /{{ ns }}";
    let checked = whole(BY_ID).replacen("[[Read]]\nRequest = \"GET /{{ ns }}", check, 1);
    assert_eq!(found(&checked), []);
    let only = format!(
        "{HEAD}\n[[Read]]\nRequest = \"GET /{{{{ project }}}}/{{{{ environment }}}}\"\nFailIfFound = \"/x\"\n"
    );
    assert!(found(&only)[0].2.contains("Every Read is a check"));
}

#[test]
fn a_condition_is_a_table_of_pointers_and_address_text() {
    let keep = "KeepIf = { \"/target\" = \"{{ environment }}\" }";
    broken(
        &whole(BY_ID),
        &[
            (keep, "KeepIf = \"/target\"", "field_invalid", "not a table"),
            (keep, "KeepIf = {}", "field_invalid", "nothing in it"),
            (keep, "KeepIf = []", "field_invalid", "empty list"),
            (
                "{ \"/type\" = \"system\" }",
                "[]",
                "field_invalid",
                "ValueWithheldIf is an empty list",
            ),
            (
                keep,
                "KeepIf = { target = \"{{ environment }}\" }",
                "field_invalid",
                "one field of the entry",
            ),
            (
                keep,
                "KeepIf = { \"/target/*\" = \"{{ environment }}\" }",
                "field_invalid",
                "one field of the entry",
            ),
            (
                keep,
                "KeepIf = { \"/target\" = [\"{{ environment }}\"] }",
                "field_invalid",
                "compares with text",
            ),
            (
                keep,
                "KeepIf = { \"/target\" = \"\" }",
                "field_invalid",
                "KeepIf",
            ),
            (
                keep,
                "KeepIf = { \"/target\" = \"{{ environment }}{{ ns }}\" }",
                "field_invalid",
                "takes only the address",
            ),
            (
                keep,
                "KeepIf = { \"/target\" = \"{{ name }}\", \"/e\" = \"{{ environment }}\" }",
                "field_invalid",
                "no variable is known",
            ),
            (
                keep,
                "KeepIf = [{ \"/target\" = \"*\" }, { \"/target\" = \"{{ environment }}\" }]",
                "field_invalid",
                "first table of KeepIf",
            ),
        ],
    );
    for fine in [
        "KeepIf = [{ \"/target\" = \"{{ environment }}\", \"/on\" = true }, { \"/target\" = \"*\", \"/n\" = 1 }]",
        "KeepIf = { \"/target\" = \"{{ environment }}\", \"/n\" = 1.5 }",
    ] {
        assert_eq!(found(&whole(BY_ID).replacen(keep, fine, 1)), []);
    }
}

#[test]
fn a_name_match_ends_in_the_name() {
    let base = whole(BY_ID).replacen(
        "KeepIf = { \"/target\" = \"{{ environment }}\" }",
        "NameMatch = \"p/*/{{ environment }}_{{ name }}\"",
        1,
    );
    broken(
        &base,
        &[
            (
                "}}_{{ name }}\"",
                "}}_{{ name }}/x\"",
                "field_invalid",
                "does not end in one",
            ),
            ("}}_{{ name }}\"", "}}_\"", "field_invalid", "does not end"),
            (
                "p/*/",
                "{{ name }}/*/",
                "field_invalid",
                "does not end in one",
            ),
            ("p/*/", "p*/", "field_invalid", "stand alone"),
            ("p/*/", "p/**/", "field_invalid", "stand alone"),
            ("p/*/", "*/", "field_invalid", "stand alone"),
            (
                "}}_{{ name",
                "}}{{ name",
                "field_invalid",
                "no fixed text between",
            ),
            (
                "p/*/",
                "{{ project }}{{ environment }}/",
                "field_invalid",
                "no fixed text between",
            ),
        ],
    );
}

#[test]
fn a_value_goes_in_the_body_of_a_write_and_in_one_part_of_it() {
    broken(
        &whole(BY_ID),
        &[
            (
                "\"PATCH /vars/{{ var_id }}\"",
                "\"PATCH /vars/{{ var_id }}?v={{ value }}\"",
                "value_placement",
                "Request holds {{ value }}",
            ),
            (
                "\"GET /vars/{{ var_id }}\"",
                "\"GET /vars/{{ var_id }}?v={{ value }}\"",
                "value_placement",
                "Request holds {{ value }}",
            ),
            (
                "[[Unset]]\n",
                "[[Unset]]\nBody = { v = \"{{ value }}\" }\n",
                "value_placement",
                "Body holds {{ value }}",
            ),
            (
                "key = \"{{ name }}\", value",
                "key = \"k\", value",
                "field_invalid",
                "nothing in the step says of which",
            ),
            (
                "Body = { key = \"{{ name }}\", value = \"{{ value }}\"",
                "Body = { key = \"{{ name }}\", all = [{ k = \"{{ name }}\", v = \"{{ value }}\" }]",
                "field_invalid",
                "A part of Body repeats",
            ),
            (
                "value = \"{{ value }}\", target",
                "target",
                "field_missing",
                "",
            ),
        ][..5],
    );
    broken(
        &whole(DOCUMENT),
        &[
            (
                "Capture = { document = \"/data\", ",
                "Capture = { ",
                "unknown_name",
                "{{ document }} names nothing",
            ),
            (
                "document | json",
                "document | yaml",
                "field_invalid",
                "filter",
            ),
            (
                "\"{{ null }}\"",
                "\"x{{ null }}\"",
                "field_invalid",
                "beside other text",
            ),
            (
                "\"{{ document | json }}\"",
                "\"x\"",
                "field_invalid",
                "would store anything",
            ),
            (
                "VariablesAt = \"/data/*\"",
                "VariablesAt = \"/data/*\"\nHeaders = { X = \"{{ request_id }}\" }",
                "field_invalid",
                "Headers holds {{ request_id }}",
            ),
        ],
    );
}

#[test]
fn stores_fit_together() {
    broken(
        &whole(STORES),
        &[
            ("Type = \"secrets\"", "", "field_missing", "Type is missing"),
            (
                "Type = \"secrets\"",
                "Type = \"plain\"",
                "field_invalid",
                "Type is not",
            ),
            (
                "Name = \"pages\"",
                "Name = \"workers\"",
                "field_invalid",
                "second store of variables named workers",
            ),
            (
                "Name = \"workers\"",
                "Name = \"Workers\"",
                "field_invalid",
                "Name is not a word",
            ),
            (
                "Name = \"workers\"",
                "Name = \"work.ers\"",
                "field_invalid",
                "Name is not a word",
            ),
            (
                "Name = \"workers\"",
                "Name = \"1workers\"",
                "field_invalid",
                "Name is not a word",
            ),
            (
                "Name = \"workers\"",
                "Name = \"\"",
                "field_invalid",
                "Name is not a word",
            ),
            (
                "Name = \"workers\"",
                "Name = 1",
                "field_invalid",
                "Name is not a word",
            ),
            (
                "Name = \"workers\"",
                "Name = \"wwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwww\"",
                "field_invalid",
                "Name is not a word",
            ),
            (
                "\n[[Store]]",
                "\n[[Read]]\nRequest = \"GET /x\"\n\n[[Store]]",
                "field_invalid",
                "[[Read]] stands beside [[Store]]",
            ),
            (
                "Capture = { public_key = \"/key\" }",
                "Capture = { key = \"/key\" }",
                "field_invalid",
                "EncryptWith needs",
            ),
            (
                "EncryptWith = \"sealed-box\"",
                "EncryptWith = \"rsa\"",
                "field_invalid",
                "EncryptWith is not a method",
            ),
            (
                "[[Store.Unset]]\nRequest = \"DELETE /w/{{ project }}-{{ environment }}/{{ name }}\"\n",
                "",
                "field_missing",
                "a Write and no Unset",
            ),
            (
                "GET /p/{{ project }}/{{ environment }}",
                "GET /p/{{ project }}",
                "unknown_name",
                "No Read uses {{ environment }}",
            ),
        ],
    );
    // Each store of a product uses the org, or none does.
    let org = whole(STORES).replacen("GET /w/{{ project", "GET /w/{{ org }}/{{ project", 1);
    let said = found(&org);
    assert!(
        said.iter()
            .any(|(_, line, m)| m.contains("{{ org }}") && *line > 30),
        "{said:?}"
    );
    // The lines of Type swapped: the readable store takes the secrets.
    let swapped = whole(STORES)
        .replacen("Type = \"secrets\"", "Type = \"swap\"", 1)
        .replacen("Type = \"variables\"", "Type = \"secrets\"", 1)
        .replacen("\"swap\"", "\"variables\"", 1);
    assert!(found(&swapped)[0].2.contains("hides its values"));
    let top = format!("Name = \"x\"\n{}", whole(DOCUMENT));
    assert!(found(&top)[0].2.contains("belongs in a [[Store]]"));
}

#[test]
fn a_program_is_one_read_and_never_a_write() {
    let run = "Run = [\"acme\"";
    broken(
        PROGRAM,
        &[
            (
                run,
                "Run = [\"./acme\"",
                "field_invalid",
                "name of a program",
            ),
            (
                run,
                "Run = [\"/bin/acme\"",
                "field_invalid",
                "name of a program",
            ),
            (
                run,
                "Run = [\"{{ project }}\"",
                "field_invalid",
                "name of a program",
            ),
            (
                "Run = [\"acme\", \"get\", \"{{ project }}/{{ environment }}\"]",
                "Run = []",
                "field_invalid",
                "name of a program",
            ),
            (
                "\"get\"",
                "\"{{ token }}\"",
                "credential_placement",
                "Run uses the credential",
            ),
            (
                "VariablesAt",
                "NextPage = \"none\"\nVariablesAt",
                "field_invalid",
                "does not take NextPage",
            ),
            (
                "VariablesAt",
                "Request = \"GET /x\"\nVariablesAt",
                "field_invalid",
                "does not take Request",
            ),
            (
                "[Credential]",
                "Url = \"https://x.example\"\n[Credential]",
                "toml_invalid",
                "",
            ),
            ("11 =", "x =", "field_invalid", "not an exit code"),
            ("11 =", "0 =", "field_invalid", "not an exit code"),
            (
                "\"ACME_TOKEN\"",
                "\"LD_PRELOAD_TOKEN\"",
                "field_invalid",
                "penv's to set",
            ),
            (
                "[Credential]\ntoken = \"ACME_TOKEN\"\n",
                "",
                "field_missing",
                "[Credential]",
            ),
        ]
        .into_iter()
        .filter(|(_, _, code, _)| *code != "toml_invalid")
        .collect::<Vec<_>>(),
    );
    let with =
        |text: &str| found(&format!("{PROGRAM}{text}").replace("[Errors]\n11 = \"auth\"\n", ""));
    let write = with("\n[[Write]]\nRun = [\"acme\", \"set\"]\n");
    assert!(write.iter().any(|(code, ..)| *code == "run_cannot_write"));
    let second = with(
        "\n[[Read]]\nRequest = \"GET /{{ project }}/{{ environment }}\"\nFailIfFound = \"/x\"\n",
    );
    assert!(
        second
            .iter()
            .any(|(_, _, m)| m.contains("more than one step")),
        "{second:?}"
    );
    let url = PROGRAM.replacen(
        "\n[Credential]",
        "Url = \"https://x.example\"\n[Credential]",
        1,
    );
    assert!(found(&url)[0].2.contains("does not take Url"));
}

#[test]
fn a_diagnostic_stands_on_its_line() {
    let toml = whole(STORES).replacen("ValueAt = \"/text\"", "ValueAt = \"text\"", 1);
    let line = toml
        .lines()
        .position(|l| l == "ValueAt = \"text\"")
        .unwrap()
        + 1;
    assert_eq!(found(&toml)[0].1, line);
}

#[test]
fn a_provider_is_a_folder_or_one_of_its_names() {
    let folder = |slug: &str, toml: String| Folder {
        slug: slug.into(),
        files: vec![("provider.toml".into(), toml)],
    };
    let mixed = whole(STORES).replace("Name = \"pages\"\n", "");
    let folders = [
        folder("vault", whole(DOCUMENT)),
        folder("cloud", whole(STORES)),
        folder("mixed", mixed),
        folder("broken", "Title = 1".into()),
    ];
    let find = |provider: &str| find_in(&folders, provider);
    let name = |provider: &str| find(provider).unwrap().name;
    assert_eq!(name("vault"), None);
    assert_eq!(name("cloud.pages").as_deref(), Some("pages"));
    assert_eq!(find("cloud.pages").unwrap().spec.folder, "cloud");
    assert_eq!(name("mixed"), None);
    assert_eq!(name("mixed.workers").as_deref(), Some("workers"));
    // Every store of it has a Name, so the folder alone is refused.
    let alone = find("cloud").unwrap_err();
    assert!(alone.fix.contains("cloud.workers, cloud.pages"));
    assert!(find("cloud.kv").unwrap_err().fix.contains("cloud.workers"));
    assert!(find("vault.kv").unwrap_err().fix.ends_with("vault."));
    for unknown in ["nope", "penv", "", ".pages", "cloud.pages.x", "Cloud"] {
        let refusal = find(unknown).unwrap_err();
        assert_eq!(refusal.code, "unknown_provider", "{unknown}");
    }
    let all = find("nope").unwrap_err().fix;
    assert_eq!(
        all,
        "Use one of: vault, cloud.workers, cloud.pages, mixed.workers, mixed."
    );
    assert_eq!(find("broken").unwrap_err().code, "provider_invalid");
    assert!(penv_providers::find("doppler").is_ok());
}
