---
name: penv-provider
description: Add or fix a secrets provider (Doppler, Vault, AWS Secrets Manager, ...) in the penv repository. Use when asked to add provider X to penv, or when a provider's cases fail.
---

# Adding a provider

A provider is a folder, `crates/penv-providers/providers/<slug>/`: one `provider.toml` and `cases/*.toml`. No Rust, no script. The test replays recorded vendor responses in memory: no network, no credential, no real value.

This is a prototype: the `penv` binary does not read from these folders yet.

## Steps

1. Run `cargo run -q -p penv-providers --example provider -- new <slug>`. Edit only the folder it prints.
2. Open the vendor's API reference. Write `cases/*.toml` from its examples **before** `provider.toml`. Every value is `{{ fake.KEY }}`. If two fields could be the value, mark the wrong one `{{ decoy.KEY }}`.
3. `source` is the docs page a case was shaped from. No page? `source = "assumed"`. Never invent a URL.
4. Fill `provider.toml`. Run `cargo run -q -p penv-providers --example provider -- test <slug>`. Fix the first diagnostic; repeat until `"ok": true`.
5. Change a case only when the vendor's docs contradict it, never to pass.
6. Never use a real account, token or value, not even in a field nothing reads.
7. If the grammar cannot express the vendor, stop and report what is missing. Do not edit `src/`.
8. Run the four commands in `AGENTS.md`. Report the `assumed` cases and say `live: false`: the folder matches the documentation, and nobody has read a real account with it.

## Commands

Each starts with `cargo run -q -p penv-providers --example provider --`. Output is JSON.

| Command | Does | Exit |
|---|---|---|
| `ls` | every provider | 0 |
| `show <slug>` | the `@penv=` line, where each address part goes, which variables are set, `next` | 0; 1 unknown slug |
| `new <slug>` | writes the folder; never overwrites | 0; 1 refused |
| `test <slug\|dir>` | loads the folder, replays its cases, runs the built-in checks | 0 ok; 3 anything to fix; 1 not found |

A refusal is `{"error", "message", "fix"}` on stderr. There is no live read.

## Example

```toml
# providers/acme/provider.toml
slug = "acme"
name = "Acme"
url = "https://api.acme.example"
headers = { Authorization = "Bearer {{ token }}" }

[credential.token]
env = "ACME_TOKEN"

[[read]]
request = "GET /v1/secrets?project={{ project }}&env={{ environment }}"
keys = "/secrets/*"
value = "/computed"
```

```toml
# providers/acme/cases/read.toml
source = "https://docs.acme.example/api/secrets"

[[exchange]]
request = "GET /v1/secrets?project=api&env=production"
headers = { authorization = "Bearer {{ fake.token }}" }
status = 200
response = '''
{"secrets": {"DATABASE_URL": {"raw": "{{ decoy.DATABASE_URL }}", "computed": "{{ fake.DATABASE_URL }}"}}}'''

[expect]
values = ["DATABASE_URL"]
```

## provider.toml

`{{ name }}` is the only logic: `org`, `project`, `environment`, a credential, a setting, or a captured name. An unknown field is an error.

| Field | Holds |
|---|---|
| `slug` | the folder's name: lowercase letters, digits, `-` |
| `name` | the vendor's name, as people say it |
| `url` | `https://api.vendor.com`; or one setting alone, `"{{ addr }}"`, for a customer's own host; or a setting as one host label, `https://x.{{ region }}.vendor.com` |
| `headers` | `{ Name = "text {{ x }}" }`. A header whose optional value is not set is left out |
| `sign` | `{ scheme = "aws-sigv4", service = "..." }`, the only signer. Reads `credential.access_key_id`, `credential.secret_access_key`, optional `credential.session_token`, `setting.region` |
| `[credential.<x>]` | `env = "VENDOR_TOKEN"`, `optional = true`. Legal in `headers` and the signer only |
| `[setting.<x>]` | the same fields, for what is not secret. An optional one is legal in `headers` only |
| `[[read]]` | one request. Several run in order; each but the last has `capture`, the last has `keys` |
| `[errors]` | `code = "/pointer"` to the vendor's error code in a bad answer, then `VendorCode = "<outcome>"` |

Inside `[[read]]`; pointers are JSON Pointers:

| Field | Holds |
|---|---|
| `request` | `"GET /path?q={{ project }}"` or `POST`. A path, never a URL. Write it unencoded; penv encodes |
| `body` | a TOML table sent as JSON |
| `capture` | `{ id = "/*/id" }`. Exactly one match: none is `not_found`, two fail the read |
| `keys` | pointer ending in `/*` to every key: members of an object or items of a list |
| `name` | pointer inside each match to the key's name. Absent: the member's own name |
| `value` | pointer inside each match to the value. Absent: the match itself |
| `next` | `"/Token"`: a top-level member copied into the next body until it is absent |
| `partial` | pointer to error codes inside a good answer. Any match fails the read |
| `prefix` | keep names that start with it, and cut it off |
| `blob` | the one name whose value is a JSON object of keys |

With `prefix` or `blob`, other names are dropped, and no match at all is `not_found`.

**You do not write these.** 401 is `auth`, 403 `denied`, 404 `not_found`, 429 `rate_limited`, 5xx `unavailable`; `[errors]` overrides them. Numbers and booleans become text. A null, absent or nested value is a key with no value. Names that are not variable names are skipped. Two rows for one key fail the read. Redirects and plain `http://` (except loopback) are refused.

## Cases

The file's name is the case's name. Required:

| Case | Expects |
|---|---|
| `read` | `values` |
| `auth_refused` | `auth`, or `denied` when the vendor does not tell a bad token apart |
| `env_refused` | `denied` or `not_found` |
| `unknown_address` | `not_found` or `denied` |
| `paged`, when `next` is used | two exchanges or more |

Add others for anything the vendor does that `read` does not show.

| Field | Holds |
|---|---|
| `source` | the https docs page, or `"assumed"` |
| `[address]` | `org`, `project`, `environment`. Default `acme`, `api`, `production` |
| `[[exchange]]` | one per request, in order |
| `request` | the exact request, with the address filled in |
| `headers` | every header, in any case. Leave out what the signer adds (`authorization`, `x-amz-date`, `x-amz-security-token`) |
| `body` | the request's JSON, as text |
| `status`, `response` | the answer. `response` is text, in `'''` |
| `[expect]` | `values = ["KEY"]` and `unset = ["KEY"]` (listed, no value), or `outcome = "auth\|denied\|not_found\|rate_limited\|unavailable"` |

A case that expects values must record every header and body sent; one that expects an outcome may leave them out.

| Placeholder | Is |
|---|---|
| `{{ fake.KEY }}` | the value `KEY` must come back with: random, with a quote, a newline, a `$` and a backslash |
| `{{ fake.token }}` | the credential or setting of that name |
| `{{ decoy.KEY }}` | a value that must not be read |
| `{{ fake.KEY \| json }}` | the same, inside JSON that is itself a JSON string. Without the backslash; it is there for this table |

## Diagnostics

Each has `file`, `line`, `column`, `code`, `message`, `fix`, and often `case` and `evidence`.

| Code | Means |
|---|---|
| `toml_invalid`, `unknown_field`, `field_missing`, `field_invalid` | the file does not follow the tables above |
| `unknown_name` | a placeholder names nothing, or a declared name is never used |
| `credential_placement` | a credential outside `headers`, or written as a literal |
| `unexpected_file` | something other than `provider.toml` and `cases/*.toml` |
| `case_invalid` | the case proves nothing as written |
| `fixture_literal_value` | a literal where a value or credential belongs. If it was real, tell the user to revoke it |
| `request_mismatch` | `evidence` has `wanted` and `sent` |
| `value_is_decoy`, `value_missing` | `evidence.found` is where the value is |
| `value_altered` | usually `\| json` used once too often or too rarely |
| `value_unexpected` | a key or value the case does not list |
| `outcome_mismatch` | `evidence` has `wanted`, `got` and the `field` that decided |
| `value_leaked` | a value would be shown in a name or an error |
| `rule_broken` | a fault in penv, not in the folder: report it |

`missing` lists required cases that do not exist. It fails too.
