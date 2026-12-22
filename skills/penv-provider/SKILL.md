---
name: penv-provider
description: Add or fix a secrets provider (Doppler, Vault, AWS Secrets Manager, ...) in the penv repository. Use when asked to add provider X to penv, or when a provider's cases fail.
---

# Adding a provider

A provider is a folder, `crates/penv-providers/providers/<slug>/`: one `provider.toml` and `cases/*.toml`. No Rust, no script. The test replays recorded vendor responses in memory: no network, no credential, no real value.

This is a prototype: the `penv` binary does not read from these folders yet.

## Steps

1. Run `cargo run -q -p penv-providers --example provider -- new <slug>`. Edit only the folder it prints.
2. Open the vendor's API reference. Write `cases/*.toml` from its examples **before** `provider.toml`. Every value is `{{ fake.KEY }}`. Every other field that could hold a value is `{{ decoy.KEY }}`.
3. `source` is the docs page a case was shaped from. No page? `source = "assumed"`. Never invent a URL.
4. Fill `provider.toml`. Run `cargo run -q -p penv-providers --example provider -- test <slug>`. Fix the first diagnostic; repeat until `"ok": true`.
5. A case can be the one that is wrong. Change it when the vendor's docs contradict it, never only to pass.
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
next = "none"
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

`{{ name }}` is the only logic: `org`, `project`, `environment`, a credential, a setting, a captured name, or `item`. An unknown field is an error. `project` and `environment` must both be used: otherwise every address reads the same keys. Use `org` only if the vendor has a level above the project; without it, an address with an org is refused.

| Field | Holds |
|---|---|
| `slug` | the folder's name: lowercase letters, digits, `-` |
| `name` | the vendor's name, as people say it |
| `url` | `https://api.vendor.com`; or one setting alone, `"{{ addr }}"`, for a customer's own host; or a setting as one host label, `https://x.{{ region }}.vendor.com` |
| `headers` | `{ Name = "text {{ x }}" }`. A header whose optional value is not set is left out |
| `sign` | `{ scheme = "aws-sigv4", service = "..." }`, the only signer. Reads `credential.access_key_id`, `credential.secret_access_key`, optional `credential.session_token`, `setting.region` |
| `[credential.<x>]` | `env = "VENDOR_TOKEN"`, `optional = true`. Legal in `headers` and the signer only |
| `[setting.<x>]` | the same fields, for what is not secret, and `default = "https://us.vendor.com"`. An optional one is legal in `headers` only. A variable is declared once |
| `[[read]]` | one kind of request. Several run in order |
| `[errors]` | `code = "/pointer"` to the vendor's error code in a bad answer, then `VendorCode = "auth\|denied\|not_found\|rate_limited\|unavailable"` |

Every `[[read]]` has `request`, and `body` if it sends one. The rest depends on its place:

| `[[read]]` | Must have | May have |
|---|---|---|
| the last | `keys`, `next` | `name`, `value`, `hidden`, `decode`, `prefix`, `blob`, `partial` |
| an earlier one that finds an id | `capture` | |
| the one before the last, when the vendor lists names and gives values one by one | `each`, `next` | `item`, `after`, `partial` |
| the last, after `each`: one answer is one key | `value`, and `{{ item }}` in its request | `hidden`, `decode`, `prefix`, `blob`, `partial` |

Pointers are JSON Pointers; `*` is every member of an object or item of a list.

| Field | Holds |
|---|---|
| `request` | `"GET /path?q={{ project }}"` or `POST`. A path, never a URL. Write it unencoded; penv encodes |
| `body` | a TOML table sent as JSON |
| `capture` | `{ id = "/*/id" }`. Exactly one match: none is `not_found`, two fail the read |
| `keys` | pointer ending in `/*` to every key |
| `name` | pointer inside each match to the key's name. Absent: the member's own name |
| `value` | pointer inside each match to the value (after `each`: inside the answer). Absent: the match itself |
| `hidden` | pointer beside `value` to a boolean. `true`: the key is listed with no value |
| `decode` | `"base64"`, the only one. Applied to the value before `blob` |
| `prefix` | keep names that start with it, and cut it off |
| `blob` | the one name whose value is a JSON object of keys, as text |
| `next` | how the list pages. `"none"`: the docs show one answer with everything. Or `{ token = "/nextToken", query = "pageToken" }`: the token at that pointer goes in the next request's query, or with `body = "NextToken"` in its body, until it is absent, null or `""` |
| `partial` | pointer to per-key errors inside a 200, `"/Errors/*/ErrorCode"`. Any entry fails the read: with the outcome `[errors]` gives its code, else `invalid_response` |
| `each` | pointer ending in `/*` to every entry to read. At most 1000 |
| `item` | pointer inside each entry to the text `{{ item }}` stands for. Absent: the entry itself |
| `after` | keep only what follows the last one of this text: `"/secrets/"` makes `projects/7/secrets/API_KEY` into `API_KEY` |

With `prefix` or `blob`, other names are dropped, and no match at all is `not_found`. After `each`, the key's name is `{{ item }}`, and a dropped item is never asked for:

```toml
[[read]]
request = "GET /v1/projects/{{ project }}/secrets"
each = "/secrets/*"
item = "/name"
after = "/secrets/"
next = { token = "/nextToken", query = "pageToken" }

[[read]]
request = "GET /v1/projects/{{ project }}/secrets/{{ item }}/latest"
value = "/payload/data"
decode = "base64"
prefix = "{{ environment }}_"
```

When one string field of the answer holds every key as JSON, `{"id": "7", "data": "{\"A\": \"...\"}"}`, that field is the blob:

```toml
keys = "/*"
blob = "data"
next = "none"
```

**You do not write these.** 401 is `auth`, 403 `denied`, 404 `not_found`, 429 `rate_limited`, 5xx `unavailable`; `[errors]` overrides them. Only 200 is a full answer. Whole numbers and booleans become text; a number with a fraction or an exponent fails the read, because its exact text is lost. A null, absent or nested value is a key with no value. A name that is not a variable name (letters, digits, `_`) is skipped and reported. Two rows for one key fail the read, and so does an answer with nothing where `keys` or `each` points, over 8 MB, or over 1000 pages. Redirects and plain `http://` (except loopback) are refused.

## Cases

The file's name is the case's name. Required:

| Case | Expects |
|---|---|
| `read` | `values` |
| `auth_refused` | `auth`, or `denied` when the vendor does not tell a bad token apart |
| `env_refused` | `denied` or `not_found` |
| `unknown_address` | `not_found` or `denied` |
| `paged`, when `next` is not `"none"` | `values`, with a second page asked for |
| `partial`, when `partial` is used | an outcome, from a 200 |

Add others for anything the vendor does that `read` does not show.

| Field | Holds |
|---|---|
| `source` | the https docs page, or `"assumed"` |
| `[address]` | `org`, `project`, `environment`. Default `api`, `production`, and `acme` if `org` is used |
| `[[exchange]]` | one per request, in order. With `each`: every page of the list, then one per item |
| `request` | the exact request, with the address filled in |
| `headers` | every header, in any case. Leave out what the signer adds (`authorization`, `x-amz-date`, `x-amz-security-token`) |
| `body` | the request's JSON, as text |
| `status`, `response` | the answer. `response` is text, in `'''` |
| `[expect]` | `values = ["KEY"]`, `unset = ["KEY"]` (listed, no value) and `skipped = ["not-a-variable"]`; or `outcome = "auth\|denied\|not_found\|rate_limited\|unavailable\|invalid_response"` |

A case that expects values must record every header and body sent; one that expects an outcome may leave them out. Every `fake` in a response must be in `values`; a value the read must not return is a `decoy`. Shorten the vendor's long ids to `item-1`: a long literal is refused.

| Placeholder | Is |
|---|---|
| `{{ fake.KEY }}` | the value `KEY` must come back with: random, with a quote, a newline, a `$` and a backslash |
| `{{ fake.token }}` | the credential or setting of that name |
| `{{ decoy.KEY }}` | a value that must not be read |
| `{{ fake.KEY \| json }}` | the same, inside JSON that is itself a JSON string, as `blob` reads: `"{\"KEY\": \"{{ fake.KEY \| json }}\"}"` |
| `{{ fake.KEY \| base64 }}` | the same in base64, for `decode` |
| `{{ fake.A, fake.B \| object \| base64 }}` | the JSON object of those keys in base64, for `decode` with `blob` |

In these tables `\|` is a plain `|`.

## Diagnostics

Each has `file`, `line`, `column`, `code`, `message`, `fix`, and often `case` and `evidence`.

| Code | Means |
|---|---|
| `toml_invalid`, `unknown_field`, `field_missing`, `field_invalid` | the file does not follow the tables above |
| `unknown_name` | a placeholder names nothing, or `project`, `environment`, `{{ item }}` or a declared name is never used |
| `address_ignored` | another project or environment gives the same read |
| `credential_placement` | a credential outside `headers`, or written as a literal |
| `unexpected_file` | something other than `provider.toml` and `cases/*.toml` |
| `case_invalid` | the case proves nothing as written |
| `fixture_literal_value` | a literal where a value or credential belongs. If it was real, tell the user to revoke it |
| `request_mismatch` | `evidence` has `wanted` and `sent` |
| `value_is_decoy`, `value_missing` | `evidence.found` is where the value is |
| `value_altered` | `decode` is missing, or `\| json` is used once too often or too rarely |
| `value_unexpected` | a key, value or skipped name the case does not list |
| `outcome_mismatch` | `evidence` has `wanted`, `got` and the `field` that decided |
| `value_leaked` | a value would be shown in a name or an error |
| `rule_broken` | a fault in penv, not in the folder: report it |

`missing` lists required cases that do not exist. It fails too. `cases` counts your files, `checks` the built-in rules.
