# Providers

A provider is where penv reads and writes an environment's values. We, [penv.cloud](https://penv.cloud), are provider `penv`, the default. The others are vendors, such as Doppler or Vault: penv calls the vendor's API from your machine with your credential, and penv.cloud is not involved.

## Choose a provider

```dotenv
# .env.schema: one of these
# @penv=acme/api                          # penv.cloud
# @penv=penv:acme/api                     # the same, named
# @penv=doppler:api                       # one part: the project
# @penv=vault:secret/api                  # two parts: org, then project
# @penv=cloudflare.workers:acme/api       # one product of a vendor that has several
```

```bash
penv provider ls                 # every vendor this penv has
penv provider show doppler       # its @penv= line, where each address part goes, the variables it needs
```

Set the variables `show` names, then run your command. penv reads them from the process environment only, never from a `.env` file:

```bash
export DOPPLER_TOKEN=...
penv check --env production
penv run --env production -- npm start
penv run --provider vault -- npm start      # another provider, for this command
```

| Setting | Precedence, first wins |
|---|---|
| Provider | [`--provider`](https://penv.cloud/docs/cli/global-options), the `@penv=` prefix, `penv` |
| API root | the environment (`PENV_URL` for `penv`, the vendor's own variable such as `VAULT_ADDR`), `[providers.<name>] url`, the provider's default |

An unknown name fails with `unknown_provider` before any request, and the error lists the names.

## Configure

```toml
# .penv/config.toml: optional, per provider
[providers.vault]
url = "https://vault.acme.internal"

[providers.doppler.environments]
production = "prd"                # your name = the vendor's name

[providers.doppler.keys]
DATABASE_URL = "db-url"           # your variable = the vendor's key
```

A product shares its vendor's section: `cloudflare.workers` reads `[providers.cloudflare]`.

### A url named only in config.toml

A pull request can change a committed file. So penv sends no credential from the environment to such a root: `run` exits 5 with `credential_withheld`, and `check` says it read only the local files. To send it, set the root in the environment too: `PENV_URL` for `penv`, `VAULT_ADDR` for Vault. For `penv`, a login or keypair this machine holds for that root still works.

## Addresses

An address is `project`, or `org/project`. With more than one part the first is the org. `penv provider show` says which form a vendor takes. The other form is refused.

Each part starts with a letter or digit and holds letters, digits, `.`, `_`, `-` and spaces, with no `..`.

### Why `eu-production` can be refused

Some vendors have no environments, so penv joins two parts into one name. Heroku's app is `<project>-<environment>`:

| Address | Environment | App | |
|---|---|---|---|
| `heroku:api-eu` | `production` | `api-eu-production` | read |
| `heroku:api` | `eu-production` | `api-eu-production` | refused |

Both would be the same app, and penv must not read or write one place under two addresses. So the later part may not hold the text that joins it. penv refuses before it sends anything (exit 3) and names the part and the text.

Move the prefix into the project, or map the environment to a name without the `-`:

```toml
[providers.heroku.environments]
eu-production = "production"        # with @penv=heroku:api-eu
```

## Read

`run`, `check`, `pull`, `reveal`, `bundle`, `scan` and `why` read a vendor as they read penv.cloud. Four things differ:

- **No cache.** Every command asks the vendor again. Offline, only `development` runs, on this machine's files, and penv says so.
- **Values a vendor never gives back.** GitHub Actions lists its secrets by name only. penv reports such a key as withheld, not missing. Set it in the environment or a local value file for `run`.
- **No write times.** `check` says that `@rotate` was not checked.
- **No console approval.** Under a coding agent, `reveal` is refused.

`penv run` masks the vendor's credential in the command's output.

## Write

```bash
penv set STRIPE_KEY --env production       # asks for the value, shows the plan, asks y/N
penv unset OLD_TOKEN --env production
penv push --env production                 # this environment's value files
penv push --env production --dry-run       # the plan, and nothing is sent
```

The plan names the vendor, the address, the host, the variables used and what happens to each key, such as new, replace, same, delete or not here. It never shows a value, of a key or of a variable penv read: beside the host, a variable that is set reads `is set`. One key that cannot be written stops the whole plan.

Without a terminal, or in CI, name the destination with `--to <provider>:<address>/<environment>`. Without it the write fails with `confirmation_required` (exit 4) and nothing is sent:

```bash
penv push --env production --to doppler:api/prd
```

`--to` decides where the write goes, whatever address `@penv=` has:

- The address and environment are the vendor's own. penv does not map them through `config.toml`.
- The provider must be the one in `@penv=` or `--provider`. Another one fails the same way, exit 4.
- `push` without `--env` sends the value files of the environment `--to` ends with.

**A coding agent cannot write to a vendor**, whatever flags it passes. It gets `confirmation_required`, the plan and the command for a person to run. `--dry-run` works for an agent.

What a write does:

1. Reads the vendor again just before it writes, and stops if the keys changed since the plan.
2. Sends each write once. A timeout is reported as unknown, not sent again.
3. Reads back what the vendor lets it read, and reports each key, such as stored, sent (the vendor never shows it), deleted, not stored, changed, unknown or not sent.

Ctrl-C while penv writes cannot take a request back. penv says so and ends: check at the vendor what arrived.

`push` sends what its files say. A line computed from a variable that only your shell has, such as `LOG_TAG=$GITHUB_TOKEN`, is refused with `value_from_environment` (exit 3) before any request. Give that value with `penv set LOG_TAG`. References between the files work.

`push` deletes nothing: not at the vendor (`--prune` is refused), and not your files.

Some vendors keep secrets and readable variables apart. A sensitive key only goes to the secrets. A key marked `@sensitive=false` goes to the variables, or to the secrets where penv does not write variables. The plan says which.

**Cloudflare Pages with a Wrangler file:** the next `wrangler` deploy removes a plain variable that `penv push` added, so put it in the Wrangler file too. A secret stays. A push is used from the next deployment on.

Not every vendor takes writes. `penv provider show` lists `write` where it does.

## Vendors read through a program

Some vendors are read through their own command-line program. A person allows that program once per machine:

```bash
penv provider add onepassword-cli
```

penv shows the file it found and which variables it will get, and asks. It keeps the path and sha256 in the OS keychain and checks the file before each run. `program_not_allowed` and `program_changed` exit 3; after an upgrade of the program, run `add` again. `penv provider rm onepassword-cli` takes the permission back.

CI has no person and no keychain, so the job names the sha256 instead. `provider add` is not needed:

```yaml
- run: penv run --env production -- npm start
  env:
    PENV_PROGRAM_SHA256: ${{ vars.OP_SHA256 }}      # several: commas between
    OP_SERVICE_ACCOUNT_TOKEN: ${{ secrets.OP_SERVICE_ACCOUNT_TOKEN }}
```

```bash
sha256sum "$(readlink -f "$(command -v op)")"      # on the same system and processor as the job
```

Install the program on `PATH`, outside the checkout. penv compares the hash before every start. It reads `PENV_PROGRAM_SHA256` from the process environment, only in CI, and never for a coding agent there.

penv takes only a program outside the repository. It starts it without a shell or input, with an empty home folder and only the variables the definition declares. These vendors are read only, on macOS and Linux.

## Add a vendor

A vendor is a folder, `crates/penv-providers/providers/<name>/`: a `provider.toml` and recorded cases. No Rust.

```bash
penv provider new acme-vault             # writes the folder and prints its path
penv provider test ./acme-vault          # replays its cases: no network, no credential
penv provider add ./acme-vault           # a private vendor, for this machine only
```

The words and the case format are in [skills/penv-provider/SKILL.md](../skills/penv-provider/SKILL.md), which a coding agent can follow. A built-in name cannot be replaced, names that start with `penv` are ours, and a schema can name a provider but never define one.

## Outcomes

[Exit codes](https://penv.cloud/docs/reference/errors) are the same for every provider:

| Case | Outcome |
|---|---|
| Key with no stored value | reported by name; the other keys still load |
| Credential refused | exit 2 |
| Address refused, or a program not allowed | exit 3 |
| Write not confirmed | exit 4 |
| No credential, or withheld from a root only `config.toml` names | exit 5 |
| No access to this environment (some vendors answer a bad credential this way) | exit 6 |
| Unknown address, rate limit, redirect, vendor down, conflict | exit 1 |

An error never quotes the vendor's answer. Requests go over HTTPS, or `http://` to this machine only, with a 30 s timeout. penv follows no redirect.

## Provider `penv`

`penv` is not a folder: it has its own client in `crates/penv-cloud`, and [Cloud-API.md](./Cloud-API.md) is its contract. [`login`](https://penv.cloud/docs/cli/login), [`project`](https://penv.cloud/docs/cli/project), [`env`](https://penv.cloud/docs/cli/env), `app` and `machine` work with penv.cloud only. With a vendor they fail with `unsupported`.

Credentials are tried in this order: `PENV_TOKEN`, a person's login, an enrolled keypair, CI OIDC, then AWS (keys, web identity, container). `set`, `unset` and `push` ask for no `--to`.
