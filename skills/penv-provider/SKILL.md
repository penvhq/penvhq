---
name: penv-provider
description: Add or fix a secrets vendor (Doppler, Vault, AWS Secrets Manager, ...) as a penv provider folder, read and write, with no Rust. Use when asked to add provider X to penv, to make a vendor writable, or when a provider's cases fail.
---

# Adding a provider

A provider is a folder, `crates/penv-providers/providers/<name>/`: one `provider.toml` and `cases/*.toml`. No Rust, no script. The test replays recorded vendor answers in memory: no network, no credential, no real value.

## Steps

1. From the repository root, run `cargo run -q -p penv -- provider new <name>`. It writes `crates/penv-providers/providers/<name>/`. Edit only that folder.
2. Open the vendor's API reference. Write `cases/*.toml` from its examples **before** `provider.toml`. Every value is `{{ fake.KEY }}`. Every other field that could hold a value is `{{ decoy.KEY }}`.
3. `Source` is the docs page a case was shaped from. No page? `Source = "assumed"`. Never invent a URL.
4. Fill `provider.toml`: `Read` first, then `Write` and `Unset` together. Run `cargo run -q -p penv -- provider test <name>`. Fix the first diagnostic; repeat until `"ok": true`.
5. A case can be the one that is wrong. Change it when the vendor's docs contradict it, never only to pass.
6. Never use a real account, token or value, not even in a field nothing reads.
7. If the words cannot express the vendor, stop and report what is missing. Do not edit `src/`. A folder that only reads is better than a write you are unsure of.
8. Run the four commands in `AGENTS.md`. Report the `assumed` cases and say `live: false`: the folder matches the documentation, and nobody has used a real account with it.

| Command | Does |
|---|---|
| `penv provider ls` | every provider |
| `penv provider show <name>` | the `@penv=` line, where each address part goes, which variables are set |
| `penv provider new <name>` | writes the folder; never overwrites |
| `penv provider test <name\|dir>` | loads the folder, replays its cases, runs the built-in checks. In this repository a name tests the folder as you edited it; elsewhere, the copy inside the binary |

`penv provider add` and `rm` are for a person. Do not run them.

## Read

```toml
# providers/heroku/provider.toml
Title = "Heroku"
Url = "https://api.heroku.com"
Headers = { Accept = "application/vnd.heroku+json; version=3", Authorization = "Bearer {{ token }}" }

[Credential]
token = "HEROKU_API_KEY"

[[Read]]  # Heroku has no environments: one app each, named project-environment
Request = "GET /apps/{{ project }}-{{ environment }}/config-vars"
VariablesAt = "/*"
NextPage = "none"
```

A list of names, then one request for each value:

```toml
# providers/gcp-secret-manager/provider.toml, in part
[[Read]]
Request = "GET /v1/projects/{{ project }}/secrets?pageToken={{ next_page }}"
VariablesAt = "/secrets/*"
NameAt = "/name"
NameMatch = "projects/*/secrets/{{ environment }}_{{ name }}"
NextPage = "/nextPageToken"

[[Read]]
Request = "GET /v1/projects/{{ project }}/secrets/{{ environment }}_{{ name }}/versions/latest:access"
ValueAt = "/payload/data"
DecodeValue = "base64"
```

An id found first:

```toml
[[Read]]
Request = "GET /v9/projects/{{ project }}?slug={{ org }}"
Capture = { project_id = "/id" }
```

## Write

One request for all keys. The member keyed `{{ name }}` repeats:

```toml
# providers/doppler/provider.toml, in part
[[Write]]
Request = "POST /v3/configs/config/secrets"
Body = { project = "{{ project }}", config = "{{ environment }}", secrets = { "{{ name }}" = "{{ value }}" } }
RefuseValuesWith = "${"  # Doppler would read it as a reference

[[Unset]]
Request = "DELETE /v3/configs/config/secret?project={{ project }}&config={{ environment }}&name={{ name }}"
```

One request to add and another to replace:

```toml
[[Write]]
OnlyIf = "variable_missing"
Request = "POST /repos/{{ org }}/{{ project }}/environments/{{ environment }}/variables"
Body = { name = "{{ name }}", value = "{{ value }}" }

[[Write]]
OnlyIf = "variable_exists"
Request = "PATCH /repos/{{ org }}/{{ project }}/environments/{{ environment }}/variables/{{ name }}"
Body = { value = "{{ value }}" }
```

The vendor keeps every key in one document. penv changes its keys and puts the rest back. There is no `Unset`: a key is removed the same way.

```toml
# providers/vault/provider.toml, in part
[[Write]]  # the whole document, as it is now
Request = "GET /v1/{{ org }}/data/{{ project }}/{{ environment }}"
Capture = { document = "/data/data", version = "/data/metadata/version" }

[[Write]]  # and back with the changes, only if nobody wrote in between
Request = "POST /v1/{{ org }}/data/{{ project }}/{{ environment }}"
Body = { options = { cas = "{{ version }}" }, data = "{{ document }}" }
```

A document the vendor holds as text takes `"{{ document | json }}"`. The vendor must refuse an old `version`; if it cannot, the folder only reads.

## Stores and products

Without `[[Store]]` the file is one store of secrets. Use `[[Store]]` when the vendor keeps secrets and readable variables apart, or when it has several products:

```toml
[[Store]]
Name = "workers"  # only for several products: @penv=cloudflare.workers:
Type = "secrets"

[[Store.Read]]  # names only
Request = "GET /client/v4/accounts/{{ org }}/workers/scripts/{{ project }}-{{ environment }}/settings"
VariablesAt = "/result/bindings/*"
KeepIf = { "/type" = "secret_text" }  # the same list also holds databases, queues and more
NameAt = "/name"
ValueAt = "withheld"
NextPage = "none"

[[Store.Write]]
Request = "PATCH /client/v4/accounts/{{ org }}/workers/scripts/{{ project }}-{{ environment }}/secrets-bulk"
Body = { secrets = { "{{ name }}" = { type = "secret_text", name = "{{ name }}", text = "{{ value }}" } } }

[[Store.Unset]]
Request = "DELETE /client/v4/accounts/{{ org }}/workers/scripts/{{ project }}-{{ environment }}/secrets/{{ name }}"
```

- Steps are then `[[Store.Read]]`, `[[Store.Write]]`, `[[Store.Unset]]`. Top-level steps and `[[Store]]` never mix.
- `Type` is `"secrets"` or `"variables"`: at most one of each per `Name`. A sensitive key never goes to `variables`.
- Two stores of one product whose Read has the same Request and VariablesAt are one place: writing a key as one type moves it.
- Products share a file only with the same Url, Headers and credential. Else make a second folder.

## A program

When the vendor has no usable API, one Read starts its command-line program. It is read only:

```toml
# providers/onepassword-cli/provider.toml
Title = "1Password (service account)"

[Credential]
token = "OP_SERVICE_ACCOUNT_TOKEN"

[[Read]]  # vault = org, item title = project/environment
Run = ["op", "item", "get", "{{ project }}/{{ environment }}", "--vault", "{{ org }}", "--format", "json", "--reveal", "--cache=false"]
VariablesAt = "/fields/*"
NameAt = "/label"
ValueAt = "/value"
```

`Run` is a program's name, never a path, and its arguments. Its output is JSON. There is one step, and no `Url`, `Headers`, `SignWith`, `ErrorCodeAt`, `Request`, `Body`, `Capture` or `NextPage`. Under `[Errors]` the keys are exit codes, `"1"` to `"255"`. The program gets the declared variables and no others.

## The 34 words

A word that is not here is an error. "At" is a JSON Pointer to where something is in the answer; `*` is every member of an object or item of a list.

**File**

| Word | Holds |
|---|---|
| `Title` | the vendor's name, as people say it. The folder's name is what `@penv=` uses |
| `Url` | `https://api.vendor.com`; or one setting alone, `"{{ addr }}"`, for a customer's own host; or a setting as one host label, `https://x.{{ region }}.vendor.com` |
| `Headers` | `{ Name = "text {{ x }}" }`. A header whose optional value is not set is left out. A step may have its own. penv adds `Content-Type: application/json` to a request with a `Body`; write one only for another type |
| `SignWith` | `"aws-sigv4:<service>"`, the only signer. Reads `access_key_id` and `secret_access_key` (and optional `session_token`) from `[Credential]`, `region` from `[Setting]` |
| `ErrorCodeAt` | the vendor's error code in a bad answer. Stands above every table |
| `[Errors]` | `VendorCode = "auth\|denied\|not_found\|rate_limited\|unavailable"` |
| `[Credential]` | `token = "VENDOR_TOKEN"`. Travels in `Headers` and the signer only |
| `[Setting]` | the same for what is not secret. A variable is declared once |
| `Env`, `Optional`, `Default` | the long form: `{ Env = "X", Optional = true }`, `{ Env = "X", Default = "https://us.vendor.com" }`. `Default` is for settings. An optional setting goes in `Headers` only |

**Blocks**: `[[Store]]` with `Name` and `Type`, `[[Read]]`, `[[Write]]`, `[[Unset]]`.

**Asking**

| Word | Holds |
|---|---|
| `Request` | `"GET /path?q={{ project }}"`. A Read takes GET or POST; Write and Unset also PUT, PATCH, DELETE. A path, never a URL. Write it unencoded; penv encodes |
| `Run` | a program and its arguments, in a Read |
| `Body` | a TOML table or list sent as JSON. `"{{ null }}"` alone is JSON null |
| `NextPage` | on every list: see [Pages](#pages) |

**Finding**

| Word | Holds |
|---|---|
| `VariablesAt` | pointer ending in `/*` to every key. One Read per store has it |
| `NameAt` | inside each entry, the key's name. Absent: the member's own name |
| `ValueAt` | inside each entry, the value. Absent: the entry itself. In a Read that runs once per key: from the top of that answer. `"withheld"`: the vendor never gives values |
| `Capture` | `{ id = "/id" }`, for later steps. Beside `VariablesAt` it belongs to each key. Else exactly one match: none is `not_found`, two fail the step. Never at, above or inside `ValueAt` |
| `NameMatch` | the vendor's full name, ending in `{{ name }}`: `"{{ environment }}/{{ name }}"`. `*` is one part between slashes. Other names are dropped; none left is `not_found` |
| `JsonVariablesIn` | the one entry whose value is a JSON object of keys, as text |
| `DecodeValue` | `"base64"`, the only one. Applied before `JsonVariablesIn` |

**Conditions**

| Word | Holds |
|---|---|
| `KeepIf` | `{ "/type" = "secret" }`: keep the entries where every pointer holds. The value is text, a number, true or false, and may hold address placeholders. A list field holds when one member is equal. An entry without the field fails the read. A list of tables is ranked: this environment's own first, shared ones after; shared ones are read and never written |
| `ValueWithheldIf` | the same shape. The key is listed with no value. A list of tables: any one is enough |
| `FailIfFound` | a pointer, or a list of them, to what makes a good answer bad: per-key errors, keys the list leaves out, an approval that waits |
| `OnlyIf` | on a Write: `variable_missing`, `variable_exists`, `document_missing`, `document_exists` |

**Sending**

| Word | Holds |
|---|---|
| `EncryptWith` | `"sealed-box"`, the only one. Needs a Write before it with `Capture = { public_key = "/key" }` |
| `RefuseValuesWith` | text the vendor would not store as it is, such as `"${"` |

**Placeholders** penv fills: `org`, `project`, `environment`, `name`, `value`, `document`, `version`, `public_key`, `request_id`, `next_page`, `null`. Others are a credential, a setting or a capture. Filters: `| json`, `| base64`.

## Rules

- **The address.** Every store's Read must use `project` and `environment`, or every address reads the same keys. Use `org` only if the vendor has a level above the project: an address with an org is then required, and else refused.
- **Text between parts.** Two address parts need text between them. Where that text is `-`, penv refuses a later part that holds `-` (`eu-production`), so prefer the vendor's own separator and never invent one. A person can map such an environment to another name under `[providers.<name>.environments]`.
- **Once or many.** A step runs once per key when its Request holds `{{ name }}` or a capture of each key. When only its Body does, the innermost list item that holds it, or the member keyed by it, repeats in one request. At most 1000 keys are read one by one.
- **A new key has no id.** A Write that uses a per-key capture needs `OnlyIf = "variable_exists"`.
- **Both or neither.** A store has `Write` and `Unset`, or only `Read`. Every `Unset` but a GET holds `{{ name }}` or a capture of each key.
- **A document** has no `Unset`, and captures `document` and `version` together. The Write that sends `{{ document }}` sends `{{ version }}` too; only a POST with `OnlyIf = "document_missing"` goes without.
- **Values.** `{{ value }}` and `{{ document }}` go in the Body of a Write, nowhere else. A value never reaches a URL or a header.
- **A check** is a Read with only `Request` and `FailIfFound`.

### Pages

| `NextPage` | Means |
|---|---|
| `"none"` | the docs show one answer with everything |
| `"/NextToken"`, and `{{ next_page }}` in Request or Body | the token at that pointer, until it is absent, null or empty. The first request leaves it out |
| `"/next"`, and no `{{ next_page }}` | a full URL, followed only to the same scheme, host and port |
| `"numbered"`, and `{{ next_page }}` | 2, 3, ... until an empty page. Only if the vendor's first page is 1 |

A step that is not a list has no `NextPage`.

### You do not write these

401 is `auth`, 403 `denied`, 404 `not_found`, 429 `rate_limited`, 5xx `unavailable`; `[Errors]` overrides them. Only 200 is a full answer to a read; a write may also answer 201 or 204, and a write of a document only 200. Whole numbers and booleans become text; a number with a fraction or an exponent fails the read, because its exact text is lost. A name that is not a variable name is skipped and reported. Two entries for one key fail the read, and so does an answer over 8 MB or over 1000 pages. Redirects and plain `http://` (except loopback) are refused. penv reads before and after a write, compares, and never sends a write twice.

## Cases

The file's name is the case's name. With several products it is `workers_read.toml`, and holds `Name = "workers"`.

```toml
# providers/doppler/cases/read.toml
Source = "https://docs.doppler.com/reference/secrets-list"

[[Exchange]]
Request = "GET /v3/configs/config/secrets?project=api&config=production&include_managed_secrets=false"
Headers = { authorization = "Bearer {{ fake.token }}" }
Status = 200
Response = '''
{"secrets": {"DATABASE": {"raw": "{{ decoy.DATABASE }}", "computed": "{{ fake.DATABASE }}"}}}'''

[Expect]
Values = ["DATABASE"]
```

```toml
# cases/write.toml
Source = "https://docs.doppler.com/reference/secrets-update"
Existing = ["DATABASE_URL"]
Set = ["DATABASE_URL", "STRIPE_KEY"]

[[Exchange]]
Request = "POST /v3/configs/config/secrets"
Headers = { authorization = "Bearer {{ fake.token }}" }
Body = '''
{"project": "api", "config": "production", "secrets": {
  "DATABASE_URL": "{{ fake.DATABASE_URL }}", "STRIPE_KEY": "{{ fake.STRIPE_KEY }}"
}}'''
Status = 200
Response = '{"secrets": {}}'

[Expect]
Accepted = ["DATABASE_URL", "STRIPE_KEY"]
```

| Read case | Expects |
|---|---|
| `read` | `Values`, or `Withheld` |
| `auth_refused` | `auth`, or `denied` when the vendor does not tell a bad token apart |
| `env_refused` | `denied` or `not_found` |
| `unknown_address` | `not_found` or `denied` |
| `paged`, when `NextPage` is not `"none"` | `Values`, with a second page asked for |
| `partial`, when a Read has `FailIfFound` | an outcome, from a 200 |
| a program: `read` and `refused` instead; `unknown_address` with `NameMatch` | `refused` expects `program_failed`, or what `[Errors]` gives |

| Write case, once the folder has a `Write` | Expects |
|---|---|
| `write` | `Accepted` alone |
| `write_refused` | the vendor's refusal: `Outcome`, and no `Accepted` |
| `unset` | `Accepted` alone, for a key in `Existing` |
| `write_new`, for a document or any `OnlyIf` | `Accepted` for a key not in `Existing` |
| `write_partial`, when a Write runs once per key | one key `Accepted`, the next `Refused`, and `Outcome` |
| `write_held`, when a Write or Unset has `FailIfFound` | `Outcome`, from a good status |
| `conflict`, for a document | `Outcome = "conflict"` |

Every Write and Unset step must be sent by some case: with two stores, add `unset_variable`, `write_new_variable` and the like. Add others for anything the vendor does that these do not show.

| Field | Holds |
|---|---|
| `Source` | the https docs page, or `"assumed"` |
| `[Address]` | `Org`, `Project`, `Environment`. Default `api`, `production`, and `acme` if `org` is used |
| `Set`, `Unset` | the keys to change. `NotSensitive`: those of `Set` that may go to variables |
| `Existing` | the keys already there: `["KEY"]`, or `{ secrets = ["KEY"], variables = ["OTHER"] }` with several stores |
| `[[Exchange]]` | one per request, in order: `Request`, `Headers`, `Body`, `Status`, `Response`. A write case records only what Write and Unset send, never the reads |
| `[[Exchange]]` of a program | `Run`, `Env`, `Exit`, `Response` |
| `[Expect]` of a read | `Values`, `Unset` (listed, no value), `Withheld`, `Skipped`; or `Outcome` |
| `[Expect]` of a write | `Accepted`, `Refused`, `Outcome`, `Pending`. A key that was not sent is in no list |

`Headers` holds every header, in any case, but not what the signer adds (`authorization`, `x-amz-date`, `x-amz-security-token`), nor the `Content-Type` penv adds. A case that expects values, and `write`, must record every header and body sent. A write refused before sending has no `[[Exchange]]`; its `Outcome` is the refusal, such as `value_refused`. `Pending = true` says that a new version stays stored beside the current one.

| Placeholder | Is |
|---|---|
| `{{ fake.KEY }}` | the value `KEY` must have: random, with a quote, a newline, a `$` and a backslash |
| `{{ fake.token }}` | the credential or setting of that name |
| `{{ decoy.KEY }}` | a value that must not be read. In a write case, the value already there |
| `{{ fake.KEY \| json }}` | the same, inside JSON that is itself a JSON string |
| `{{ fake.KEY \| base64 }}` | the same in base64, for `DecodeValue` |
| `{{ fake.A, fake.B \| object \| base64 }}` | the JSON object of those keys in base64 |
| `{{ fake.KEY \| sealed }}` | the same, encrypted to `{{ fake.public_key }}` |
| `{{ fake.request_id }}` | what `{{ request_id }}` sends |

Ids: a capture of each key is `<capture>-<KEY>` in a write case (`entry_id-DATABASE_URL`), one captured once is `<capture>`. Every `fake` in a read's response must be in `Values`. Shorten the vendor's long ids to `item-1`: a long literal is refused. In these tables `\|` is a plain `|`.

## Diagnostics

Each has `file`, `line`, `column`, `code`, `message`, `fix`, and often `case` and `evidence`.

| Code | Means |
|---|---|
| `toml_invalid`, `unknown_field`, `field_missing`, `field_invalid` | the file does not follow the tables above |
| `unknown_name` | a placeholder names nothing, or a declared name or address part is never used |
| `address_ignored` | another project or environment gives the same read |
| `credential_placement` | a credential outside `Headers`, or written as a literal |
| `value_placement` | `{{ value }}` or `{{ document }}` outside the Body of a Write, or a `Capture` that touches the value |
| `run_cannot_write` | `Run` in a Write or an Unset |
| `unexpected_file` | something other than `provider.toml` and `cases/*.toml` |
| `case_invalid` | the case proves nothing as written |
| `fixture_literal_value` | a literal where a value or credential belongs. If it was real, tell the user to revoke it |
| `request_mismatch` | `evidence` shows what was sent |
| `step_unused` | no case sends this Write or Unset |
| `value_is_decoy`, `value_missing` | `evidence.found` is where the value is |
| `value_altered` | `DecodeValue` is missing, or `\| json` is used once too often or too rarely |
| `value_unexpected` | a key, value or skipped name the case does not list |
| `outcome_mismatch` | `evidence` has `wanted`, `got` and the `field` that decided |
| `value_leaked` | a value would be shown in a URL, a header, a name or an error |
| `rule_broken` | a fault in penv, not in the folder: report it |

`missing` lists required cases that do not exist. It fails too. `cases` counts your files, `checks` the built-in rules.
