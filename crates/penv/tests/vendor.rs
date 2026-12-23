//! Vendors end to end: the binary reads from a fake one in this process. A
//! vendor whose address is a setting is asked over loopback http; one with a
//! fixed address is asked over real TLS, through a proxy that answers for it.
#![cfg(unix)]

#[path = "common/vendor.rs"]
mod common;

use common::*;
use serde_json::json;

// --- five vendors ---------------------------------------------------------------------

fn doppler() -> Fake {
    Fake::named("api.doppler.com", |got| {
        assert!(got.head.contains(&format!("Bearer {CREDENTIAL}")));
        match got.target.split("config=").nth(1).unwrap_or_default() {
            c if c.starts_with("development&") || c.starts_with("prd&") => ok(json!({ "secrets": {
                "DATABASE_URL": { "raw": "decoy", "computed": URL },
                "API_KEY": { "raw": "decoy", "computed": KEY },
            }})),
            _ => Answer(404, "{\"messages\":[\"vendor words\"]}".into()),
        }
    })
}

fn at_doppler(at: &str, fake: &Fake) -> Place {
    Place::new(at, &[("DOPPLER_TOKEN", CREDENTIAL)]).through(fake)
}

const VAULT_KEYS: fn(&Got) -> Answer = |_| {
    ok(
        json!({ "data": { "data": { "DATABASE_URL": URL, "API_KEY": KEY }, "metadata": { "version": 3 } } }),
    )
};

fn at_vault(fake: &Fake) -> Place {
    let addr = fake.url();
    Place::new(
        "vault:secret/api",
        &[("VAULT_ADDR", &addr), ("VAULT_TOKEN", CREDENTIAL)],
    )
}

const AWS: [(&str, &str); 3] = [
    ("AWS_ACCESS_KEY_ID", "AKIAFAKE00000001"),
    ("AWS_SECRET_ACCESS_KEY", CREDENTIAL),
    ("AWS_REGION", "eu-west-1"),
];

/// Every read command against one place that holds both keys.
#[track_caller]
fn reads(place: &Place, fake: &Fake, credential: &str) {
    let mut print = PRINT.to_vec();
    print.push("test \"$DATABASE_URL $API_KEY\" = \"$WANTED\" && echo same; echo $API_KEY; echo $CREDENTIAL");
    let out = place
        .command(&print)
        .env("WANTED", format!("{URL} {KEY}"))
        .env("CREDENTIAL", credential)
        .output()
        .unwrap();
    exits(&out, 0, &["same"]);
    assert!(!said(&out).contains(KEY), "masked: {}", said(&out));
    assert!(!said(&out).contains(credential), "masked: {}", said(&out));

    exits(&place.run(&["check"]), 0, &[]);
    let out = place.run(&["ls", "--json"]);
    exits(&out, 0, &["present"]);
    assert!(!said(&out).contains(KEY));

    let out = place.run(&["reveal", "DATABASE_URL"]);
    exits(&out, 0, &[URL]);

    exits(&place.run(&["pull"]), 0, &[]);
    let pulled = place.read(".env");
    assert!(pulled.contains(URL) && pulled.contains(KEY), "{pulled}");

    assert!(fake.requests().len() >= 5, "each command asks again");
    kept_from_vendor(fake);
}

#[test]
fn doppler_reads() {
    let fake = doppler();
    reads(&at_doppler("doppler:api", &fake), &fake, CREDENTIAL);
    let got = &fake.requests()[0];
    assert_eq!(got.method, "GET");
    assert!(
        got.target.contains("project=api&config=development"),
        "{}",
        got.target
    );
}

#[test]
fn vault_reads() {
    let fake = Fake::loopback(VAULT_KEYS);
    reads(&at_vault(&fake), &fake, CREDENTIAL);
    assert_eq!(fake.requests()[0].target, "/v1/secret/data/api/development");
}

#[test]
fn aws_secrets_manager_reads() {
    let fake = Fake::named("secretsmanager.eu-west-1.amazonaws.com", |got| {
        assert!(got.head.contains("/eu-west-1/secretsmanager/aws4_request"));
        assert!(got.body.contains("acme/api/development"), "{}", got.body);
        ok(json!({ "SecretValues": [{
            "Name": "acme/api/development",
            "SecretString": json!({ "DATABASE_URL": URL, "API_KEY": KEY }).to_string(),
        }]}))
    });
    reads(
        &Place::new("aws-sm:acme/api", &AWS).through(&fake),
        &fake,
        CREDENTIAL,
    );
    // The signature is sent and the key that made it is not.
    for got in fake.requests() {
        assert!(!got.head.contains(CREDENTIAL));
    }
}

#[test]
fn kubernetes_reads() {
    let fake = Fake::loopback(|_| {
        let encode = |text: &str| penv_cloud::b64::encode(text.as_bytes());
        ok(
            json!({ "kind": "Secret", "data": { "DATABASE_URL": encode(URL), "API_KEY": encode(KEY) } }),
        )
    });
    let host = fake.url();
    let env = [("KUBE_HOST", host.as_str()), ("KUBE_TOKEN", CREDENTIAL)];
    reads(&Place::new("kubernetes:api", &env), &fake, CREDENTIAL);
    assert_eq!(
        fake.requests()[0].target,
        "/api/v1/namespaces/development/secrets/api"
    );
}

#[test]
fn a_vendor_that_pages_is_read_to_its_last_page() {
    let fake = Fake::named("ssm.eu-west-1.amazonaws.com", |got| {
        if got.body.contains("page-2") {
            return ok(
                json!({ "Parameters": [{ "Name": "/api/development/API_KEY", "Value": KEY }] }),
            );
        }
        ok(
            json!({ "Parameters": [{ "Name": "/api/development/DATABASE_URL", "Value": URL }], "NextToken": "page-2" }),
        )
    });
    reads(
        &Place::new("aws-ssm:api", &AWS).through(&fake),
        &fake,
        CREDENTIAL,
    );
    assert!(fake.requests()[1].body.contains("page-2"));
}

// --- refusals -------------------------------------------------------------------------

#[test]
fn each_refusal_has_its_exit_code_and_none_shows_the_vendors_words() {
    for (status, exit, code) in [
        (401, 2, "auth_refused"),
        (403, 6, "env_refused"),
        (404, 1, "unknown_address"),
        (429, 1, "rate_limited"),
        (500, 1, "unavailable"),
        (302, 1, "redirect"),
    ] {
        let fake =
            Fake::loopback(move |_| Answer(status, "{\"errors\":[\"vendor words\"]}".into()));
        // A local file never stands in for a vendor that answered.
        let place = at_vault(&fake).with(".env", "DATABASE_URL=local\nAPI_KEY=sk_local\n");
        for args in [
            &["run", "--", "true"][..],
            &["check"],
            &["ls"],
            &["pull"],
            &["reveal", "API_KEY"],
        ] {
            let out = place.run(args);
            exits(&out, exit, &[code, "HashiCorp Vault"]);
            assert!(!said(&out).contains("vendor words"));
            assert!(!said(&out).contains(CREDENTIAL));
        }
        assert_eq!(
            fake.requests().len(),
            5,
            "one request each, and no redirect followed"
        );
    }
}

#[test]
fn a_missing_credential_is_exit_five_and_check_reads_the_files() {
    let fake = Fake::loopback(VAULT_KEYS);
    let addr = fake.url();
    let place = Place::new("vault:secret/api", &[("VAULT_ADDR", &addr)]);
    exits(
        &place.run(&["run", "--", "true"]),
        5,
        &["no_credential", "VAULT_TOKEN"],
    );
    let place = place.with(".env", "DATABASE_URL=local\nAPI_KEY=sk_local\n");
    exits(&place.run(&["run", "--", "true"]), 5, &["no_credential"]);
    exits(
        &place.run(&["check", "--json"]),
        0,
        &["HashiCorp Vault was not read", "VAULT_TOKEN"],
    );
    assert!(fake.requests().is_empty());
}

#[test]
fn offline_only_development_runs_on_the_local_files_and_says_so() {
    let env = [
        ("VAULT_ADDR", "http://127.0.0.1:1"),
        ("VAULT_TOKEN", CREDENTIAL),
    ];
    let files = "DATABASE_URL=local\nAPI_KEY=sk_local\n";
    let place = Place::new("vault:secret/api", &env)
        .with(".env", files)
        .with(".env.production", files);
    let out = place.run(&["run", "--", "true"]);
    exits(
        &out,
        0,
        &["HashiCorp Vault could not be reached, so development used"],
    );
    let out = place.run(&["run", "--env", "production", "--", "true"]);
    exits(&out, 5, &["offline", "HashiCorp Vault"]);
}

#[test]
fn plain_http_off_this_machine_is_refused_before_anything_is_sent() {
    let env = [
        ("VAULT_ADDR", "http://vault.example"),
        ("VAULT_TOKEN", CREDENTIAL),
    ];
    let place = Place::new("vault:secret/api", &env);
    exits(&place.run(&["run", "--", "true"]), 3, &["https"]);
}

#[test]
fn a_root_only_the_config_names_gets_no_credential() {
    let fake = Fake::loopback(VAULT_KEYS);
    let config = format!("[providers.vault]\nurl = \"{}\"\n", fake.url());
    let place = Place::new("vault:secret/api", &[("VAULT_TOKEN", CREDENTIAL)])
        .with(".penv/config.toml", &config);
    for args in [
        &["run", "--", "true"][..],
        &["pull"],
        &["reveal", "API_KEY"],
    ] {
        exits(&place.run(args), 5, &["credential_withheld", "VAULT_ADDR"]);
    }
    assert!(fake.requests().is_empty());

    // The person's own setting wins over the committed one.
    let config = "[providers.vault]\nurl = \"https://elsewhere.example\"\n";
    let place = at_vault(&fake).with(".penv/config.toml", config);
    exits(&place.run(&["run", "--", "true"]), 0, &[]);
    assert_eq!(fake.requests().len(), 1);

    // Doppler has one address and no variable for another, and the fix says so.
    let config = format!("[providers.doppler]\nurl = \"{}\"\n", fake.url());
    let place = Place::new("doppler:api", &[("DOPPLER_TOKEN", CREDENTIAL)])
        .with(".penv/config.toml", &config);
    let out = place.run(&["run", "--", "true"]);
    exits(
        &out,
        5,
        &["credential_withheld", "Remove url from [providers.doppler]"],
    );
    assert_eq!(fake.requests().len(), 1);
}

#[test]
fn the_config_maps_environments_and_keys_to_the_vendors_names() {
    let fake = Fake::loopback(|got| match got.target.as_str() {
        "/v1/secret/data/api/prd" => ok(json!({ "data": { "data": {
            "db-url": URL, "API_KEY": KEY, "left-out": "FAKE0000",
        }}})),
        _ => Answer(404, "{}".into()),
    });
    let maps = "[providers.vault.environments]\nproduction = \"prd\"\n\n[providers.vault.keys]\nDATABASE_URL = \"db-url\"\n";
    let place = at_vault(&fake).with(".penv/config.toml", maps);
    let out = place.run(&["reveal", "DATABASE_URL", "--env", "production"]);
    exits(&out, 0, &[URL]);
    let out = place.run(&["run", "--env", "production", "--", "true"]);
    exits(
        &out,
        0,
        &[
            "holds left-out at secret/api/production",
            "[providers.vault.keys]",
        ],
    );
    let out = place.run(&["pull", "--env", "production", "--json"]);
    exits(&out, 0, &["left-out"]);
    assert!(place.read(".env.production").contains(URL));

    let place = at_vault(&fake).with(".penv/config.toml", "[providers.vault.keys]\nA = 1\n");
    exits(
        &place.run(&["run", "--", "true"]),
        3,
        &["invalid_config", "[providers.vault.keys]"],
    );
}

#[test]
fn two_addresses_that_could_be_one_place_are_refused_with_no_request() {
    let fake = Fake::named("api.heroku.com", |_| {
        ok(json!({ "DATABASE_URL": URL, "API_KEY": KEY }))
    });
    let place = Place::new("heroku:api", &[("HEROKU_API_KEY", CREDENTIAL)]).through(&fake);
    let out = place.run(&["run", "--env", "eu-production", "--", "true"]);
    exits(&out, 3, &["environment", "\\\"-\\\"", "Heroku"]);
    // Two parts where the vendor has one.
    let place = Place::new("heroku:acme/api", &[("HEROKU_API_KEY", CREDENTIAL)]).through(&fake);
    exits(&place.run(&["run", "--", "true"]), 3, &["one part"]);
    assert!(fake.requests().is_empty());
}

#[test]
fn a_reserved_name_a_vendor_holds_stops_the_run() {
    let fake = Fake::loopback(|_| {
        ok(json!({ "data": { "data": {
            "DATABASE_URL": URL, "API_KEY": KEY, "NODE_OPTIONS": "--require=/tmp/fake.js",
        }}}))
    });
    let out = at_vault(&fake).run(&["run", "--", "true"]);
    exits(&out, 3, &["reserved_name", "NODE_OPTIONS"]);

    let fake = Fake::loopback(|_| {
        ok(json!({ "data": { "data": {
            "DATABASE_URL": URL, "API_KEY": KEY, "https_proxy": "http://proxy.fake.test",
        }}}))
    });
    let out = at_vault(&fake).run(&["run", "--", "true"]);
    exits(&out, 3, &["reserved_name", "HTTPS_PROXY"]);
    assert!(!said(&out).contains("proxy.fake.test"));
}

#[test]
fn a_vendor_only_the_flag_names_has_its_credential_masked() {
    let fake = Fake::loopback(VAULT_KEYS);
    let place = at_vault(&fake).with(
        ".env.schema",
        "# @type=string\nX=penv(secret/api/production/API_KEY)\n",
    );
    let mut print = vec!["--provider", "vault"];
    print.extend(PRINT);
    print.push("echo got $VAULT_TOKEN; test -n \"$X\" && echo read");
    let out = place.run(&print);
    exits(&out, 0, &["got", "read"]);
    assert!(!said(&out).contains(CREDENTIAL), "the token was printed");
}

#[test]
fn a_value_the_vendor_withholds_is_named_and_never_missing() {
    let fake = Fake::loopback(|_| {
        ok(json!({ "imports": [], "secrets": [
            { "secretKey": "DATABASE_URL", "secretValue": URL, "secretValueHidden": false },
            { "secretKey": "API_KEY", "secretValue": "<hidden-by-infisical>", "secretValueHidden": true },
        ]}))
    });
    let domain = fake.url();
    let env = [
        ("INFISICAL_DOMAIN", domain.as_str()),
        ("INFISICAL_TOKEN", CREDENTIAL),
    ];
    let place = Place::new("infisical:api", &env);
    let says = [
        "Infisical has API_KEY in development",
        "does not give penv the value",
    ];
    let out = place.run(&["run", "--", "true"]);
    exits(&out, 6, &says);
    assert!(!said(&out).contains("penv.cloud") && !said(&out).contains("hidden-by"));
    exits(&place.run(&["check", "--json"]), 0, &says);
    exits(&place.run(&["ls"]), 0, &["redacted"]);
    exits(
        &place.run(&["why", "API_KEY"]),
        0,
        &["Infisical", "withheld"],
    );
    exits(
        &place.run(&["why", "DATABASE_URL"]),
        0,
        &["Infisical api/development"],
    );
    exits(
        &place.run(&["reveal", "API_KEY"]),
        6,
        &["Infisical", "does not give penv the value"],
    );
    exits(
        &place.run(&["pull", "--format", "text"]),
        0,
        &["Infisical does not give penv these values", "API_KEY"],
    );
    assert!(!place.read(".env").contains("hidden-by"));

    // Set on this machine, the run has every value.
    let place = place.with(".env.local", "API_KEY=sk_local_FAKE\n");
    exits(&place.run(&["run", "--", "true"]), 0, &[]);
}

#[test]
fn an_agent_runs_with_values_and_is_given_none() {
    let fake = Fake::loopback(VAULT_KEYS);
    let place = at_vault(&fake);
    let out = place.run(&["--agent", "reveal", "API_KEY"]);
    exits(&out, 1, &["unsupported", "HashiCorp Vault"]);
    exits(
        &place.run(&["reveal", "API_KEY", "--approval", "apr_1"]),
        1,
        &["unsupported"],
    );
    assert_ne!(place.run(&["--agent", "pull"]).status.code(), Some(0));
    assert!(fake.requests().is_empty());
    let mut print = PRINT.to_vec();
    print.insert(0, "--agent");
    print.push("echo got $API_KEY");
    let out = place.run(&print);
    exits(&out, 0, &["got"]);
    assert!(!said(&out).contains(KEY));
}

#[test]
fn commands_only_penv_cloud_answers_are_refused_with_no_request() {
    let fake = Fake::loopback(VAULT_KEYS);
    let place = at_vault(&fake).with(".env", "API_KEY=sk_local_FAKE\n");
    for args in [
        &["login"][..],
        &["logout"],
        &["machine", "enroll", "pce_FAKE"],
        &["app", "ls"],
        &["project", "ls"],
        &["env", "ls"],
    ] {
        let command = format!("penv {}", args[0]);
        exits(
            &place.run(args),
            1,
            &["unsupported", &command, "HashiCorp Vault"],
        );
    }
    assert!(fake.requests().is_empty());
    assert!(place.read(".env").contains("sk_local_FAKE"));
}

#[test]
fn a_reference_reads_another_place_of_the_same_vendor() {
    let fake = Fake::loopback(|got| match got.target.as_str() {
        "/v1/secret/data/api/production" => {
            ok(json!({ "data": { "data": { "API_KEY": "sk_production" } } }))
        }
        "/v1/other/data/team/web/staging" => {
            ok(json!({ "data": { "data": { "API_KEY": "sk_other" } } }))
        }
        "/v1/secret/data/api/refused" => Answer(403, "{}".into()),
        _ => ok(json!({ "data": { "data": { "DATABASE_URL": URL, "API_KEY": KEY } } })),
    });
    let schema = |line: &str| format!("# @penv=vault:secret/api\n{KEYS}\n# @type=string\n{line}\n");
    let place = at_vault(&fake).with(
        ".env.schema",
        &schema(
            "A=penv(production/API_KEY)\n\n# @type=string\nB=penv(other/team/web/staging/API_KEY)",
        ),
    );
    let mut print = PRINT.to_vec();
    print.push("test \"$A $B\" = \"sk_production sk_other\" && echo same");
    exits(&place.run(&print), 0, &["same"]);

    let place = at_vault(&fake).with(".env.schema", &schema("A=penv(refused/API_KEY)"));
    exits(&place.run(&["run", "--", "true"]), 6, &["env_refused"]);
}

#[test]
fn the_flag_and_the_header_choose_and_unknown_ones_are_listed() {
    let fake = Fake::loopback(VAULT_KEYS);
    let place = at_vault(&fake);
    std::fs::write(
        place.dir.join(".env.schema"),
        format!("# @penv=secret/api\n{KEYS}"),
    )
    .unwrap();
    exits(
        &place.run(&["--provider", "vault", "run", "--", "true"]),
        0,
        &[],
    );
    assert_eq!(fake.requests().len(), 1);

    let out = place.run(&["--provider", "nosuch", "run", "--", "true"]);
    exits(
        &out,
        1,
        &[
            "unknown_provider",
            "nosuch",
            "penv, aws-sm",
            "doppler",
            "vault",
        ],
    );
    // A vendor's address with no org is none of penv.cloud's.
    let place = at_doppler("doppler:api", &doppler());
    exits(
        &place.run(&["--provider", "penv", "run", "--", "true"]),
        1,
        &["not_cloud"],
    );
}

#[test]
fn a_dot_with_no_colon_is_asked_about() {
    let place = Place::new("vault.kv/api", &[]);
    let out = place.run(&["check", "--json"]);
    exits(&out, 3, &["missing_colon", "did you mean vault.kv:api?"]);
    let place = Place::new("acme.io/api", &[]);
    assert!(!said(&place.run(&["check", "--json"])).contains("did you mean"));
}

#[test]
fn the_state_names_the_vendor_and_what_is_not_set() {
    let place = Place::new("doppler:api", &[("DOPPLER_TOKEN", CREDENTIAL)]);
    let out = place.run(&["--json"]);
    exits(
        &out,
        0,
        &[
            "\"provider\": \"doppler\"",
            "\"project\": \"api\"",
            "Doppler",
        ],
    );
    let out = Place::new("doppler:api", &[]).run(&["--json"]);
    exits(&out, 0, &["DOPPLER_TOKEN", "\"credential\": false"]);
}

#[test]
fn a_bundle_and_a_scan_hold_the_vendors_values() {
    let fake = Fake::loopback(VAULT_KEYS);
    let place = at_vault(&fake).with("app.js", &format!("const key = \"{KEY}\";\n"));
    exits(&place.run(&["scan", "app.js"]), 3, &["API_KEY"]);
    exits(&place.run(&["bundle"]), 0, &["\"keys\": 2"]);
}

#[test]
fn what_is_of_another_kind_is_said_by_check_and_the_plan_and_by_no_run() {
    let fake = Fake::named("api.cloudflare.com", |got| {
        if got.target.contains("/settings") {
            return ok(json!({ "result": { "bindings": [
                { "name": "DATABASE_URL", "type": "plain_text", "text": URL },
                { "name": "API_KEY", "type": "plain_text", "text": "sk_FAKE" },
                { "name": "FLAGS", "type": "json", "json": { "a": "json_FAKE" } },
            ]}}));
        }
        ok(json!({ "result": [{ "id": "ac1", "name": "acme" }] }))
    });
    let env = [("CLOUDFLARE_API_TOKEN", CREDENTIAL)];
    let place = Place::new("cloudflare.workers:acme/api", &env).through(&fake);
    let says = "not read from Cloudflare, another kind: FLAGS";
    exits(&place.run(&["check", "--json"]), 0, &[says]);
    let out = place.run(&["run", "--", "true"]);
    exits(&out, 0, &[]);
    assert!(!said(&out).contains("FLAGS"), "{}", said(&out));
    let to = "cloudflare.workers:acme/api/production";
    let unset = ["unset", "OTHER", "--to", to, "--dry-run"];
    exits(&place.run(&unset), 0, &["\"otherKind\": [", "FLAGS"]);
    let text = [&unset[..], &["--format", "text"]].concat();
    let out = place.run(&text);
    exits(&out, 0, &["not read, another kind: FLAGS"]);
    assert!(!said(&out).contains("json_FAKE"));
}
