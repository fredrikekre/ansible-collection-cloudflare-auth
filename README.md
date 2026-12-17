# fredrikekre.cloudflare_auth

An Ansible collection for using short-lived Cloudflare credentials from a `cf` CLI login,
so that no long-lived API token has to be stored in e.g. Ansible Vault.

It has two lookup plugins:

- `fredrikekre.cloudflare_auth.token` creates an Account API token that expires, limited to the
  zones and permissions you ask for, and caches it.
- `fredrikekre.cloudflare_auth.oauth_token` returns the OAuth token of the `cf` login itself,
  preferably of a dedicated `cf` profile with only the scopes you need.

|                | `token`                                                      | `oauth_token` with a dedicated profile                     |
|----------------|--------------------------------------------------------------|------------------------------------------------------------|
| Limited to     | the zones and permissions given in each lookup               | the scopes of the profile, but all zones in the account    |
| Lifetime       | 8 hours by default (configurable), cached in plain text       | about 1 hour, nothing cached beyond what `cf` stores       |
| Needs          | the API Token Provisioning role and the `account_api_tokens:create` scope | a normal `cf` login                           |
| Side effects   | creates tokens in the account, which remain listed until they expire | none                                               |
| Depends on     | documented `cf` commands                                     | the login file format of `cf` and when `cf` renews tokens  |

## Install

From a local checkout, in a `requirements.yml`:

```yaml
collections:
  - name: /path/to/ansible-collection-cloudflare-auth
    type: dir
```

or from git:

```yaml
collections:
  - name: https://github.com/fredrikekre/ansible-collection-cloudflare-auth.git
    type: git
    version: master
```

## `token`

Needs `cf` 1.1.0 or later, which asks for the `account_api_tokens:create` OAuth scope at login
(see the [changelog](https://developers.cloudflare.com/changelog/post/2026-10-01-account-api-token-provisioning/)).
Your Cloudflare user must be a Super Administrator or have the API Token Provisioning role.

A token can only get permissions that your user has *and* that the OAuth scopes of the login
allow; Cloudflare refuses to create it otherwise (error 1001). The default `cf auth login` has
all the scopes, but you can use a dedicated profile with only what you need. For example, for
tokens with `Zone Read` and `DNS Write`:

```bash
npm install -g cf
cf auth create ansible-tokens --scopes account_api_tokens:create zone.read dns.write
export CLOUDFLARE_AUTH_PROFILE=ansible-tokens
export CLOUDFLARE_ACCOUNT_ID="<your account id>"   # or add the account:read scope
```

- `account_api_tokens:create` creates the tokens (and lists permission groups).
- `zone.read` lets `cf` look up zone IDs, and allows the `Zone Read` permission group in the
  created tokens.
- `dns.write` allows the `DNS Write` permission group in the created tokens.
- `cf` has two styles of scopes: the older Wrangler ones (`zone:read`, `dns_records:edit`, ...)
  and the newer "dotted" ones (`zone.read`, `dns.write`, ...), which match the API token
  permission groups. The login consent page shows them by those names, e.g. `zone.read` as
  "Zone Read", while `zone:read` shows as "Account zone read". Only the dotted ones count when
  creating a token; for example `zone:read` does not allow `Zone Read` (Cloudflare refuses with
  error 1001). `cf auth scopes` lists them.
- Without `account:read`, `cf` can not look up the account, so set `CLOUDFLARE_ACCOUNT_ID` (or
  the `account_id` option).

By default the token only has the `Zone Read` permission. Ask for anything else explicitly:

```yaml
api_token: "{{ lookup('fredrikekre.cloudflare_auth.token', 'example.com', permissions=['Zone Read', 'DNS Write']) }}"
```

A single token can cover several zones, and the lifetime can be changed:

```yaml
api_token: "{{ lookup('fredrikekre.cloudflare_auth.token', 'example.com', 'example.org',
                      permissions=['Zone Read', 'DNS Read'], lifetime=3600) }}"
```

If your login can't list permission names, pass IDs with `permission_ids=['...']`.

- Tokens are cached in plain text, readable only by you. The default cache directory is
  `$XDG_CACHE_HOME/fredrikekre.cloudflare_auth` if `XDG_CACHE_HOME` is an absolute path.
  Otherwise it is `~/.cache/fredrikekre.cloudflare_auth`.
  Tokens are cached separately for each `cf` configuration directory and profile. Delete the
  cache after revoking a token or replacing the login in an existing profile.
- The lookup creates a real token if none is cached, also with `--check`.

## `oauth_token`

Use a `cf` profile that only has the scopes you need:

```bash
cf auth create ansible --scopes zone:read dns_records:read dns_records:edit
```

```yaml
api_token: "{{ lookup('fredrikekre.cloudflare_auth.oauth_token', profile='ansible', scopes=['dns_records:edit']) }}"
```

`scopes` makes the lookup fail early, with a hint on how to log in again, if the login is
missing a scope. It does not limit the token.

- The token is read from the `cf` login file, `<config dir>/config/<profile>.json`, where the
  config dir is the one `cf` uses: `$XDG_CONFIG_HOME/cloudflare` if `XDG_CONFIG_HOME` is
  set, otherwise `~/.config/cloudflare` (Linux) or `~/Library/Preferences/cloudflare`
  (macOS). The token is valid for about an hour. `cf` renews it, without a browser, the first time it is
  used after it has expired, so if the token has expired the lookup runs `cf auth whoami`.
  The lookup itself never changes the login.
- If the token is still valid but expires within a minute (`min_left`), the lookup fails,
  since `cf` can not renew it yet. Try again a minute later, or log in again.
- With a custom `config_dir`, automatic renewal works when the directory is named
  `cloudflare`. The lookup sets `XDG_CONFIG_HOME` to its parent for `cf auth whoami`.
  For other directory names the lookup can only read an unexpired login.
- Encrypted logins (`CLOUDFLARE_AUTH_USE_KEYRING`) are not supported.

## Notes

- Both need a person to have logged in with `cf`, so use a normal API token in CI.
- Both remove `CLOUDFLARE_API_TOKEN` and `CF_API_TOKEN` from the environment passed to `cf`
  so an exported token cannot override the saved login. They also remove `CLOUDFLARE_API_KEY`,
  `CLOUDFLARE_EMAIL`, `CF_API_KEY` and `CF_EMAIL` as a precaution.
- Both lookups lock `~/.cache/fredrikekre.cloudflare_auth/locks/<profile>.lock` to prevent concurrent
  renewals of the same login, even when processes use different `XDG_CACHE_HOME` or
  `cache_dir` values. Parallel lookups sharing a token cache create each token only once.
  `cf` commands run outside Ansible do not take this lock.
- Linux and macOS control nodes only.
- Run `ansible-doc -t lookup fredrikekre.cloudflare_auth.<name>` for every option.

## Development

The tests run both lookups through the `ansible` command, against a fake `cf` and fake login
files, so they need neither network access nor a Cloudflare login:

```bash
python -m venv .venv
.venv/bin/pip install ansible-core pytest
.venv/bin/pytest tests
```

CI (`.github/workflows/ci.yml`) also runs `ansible-test sanity`, which needs the collection to
be checked out at `ansible_collections/fredrikekre/cloudflare_auth`.
