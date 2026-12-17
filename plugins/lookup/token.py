# Copyright (c) 2026 Fredrik Ekre
# MIT License (see LICENSE)
from __future__ import annotations

DOCUMENTATION = r"""
name: token
author: Fredrik Ekre (@fredrikekre)
short_description: Get a short-lived Cloudflare API token using the cf CLI login
description:
  - Creates an account API token that expires, limited to the zones and permissions you ask for.
  - Uses the login saved by C(cf auth login), so no long-lived token is needed.
  - Caches the token on the control node and reuses it until it is close to expiring.
requirements:
  - The C(cf) command (version 1.1.0 or later) on the control node, signed in with C(cf auth login)
    or C(cf auth create <profile>). The login needs the C(account_api_tokens:create) OAuth scope.
  - The Cloudflare user must be a Super Administrator or have the API Token Provisioning role.
  - A token can only get permissions that the user has, and that the OAuth scopes of the login allow.
    For example, C(Zone Read) needs the C(zone.read) scope and C(DNS Write) needs C(dns.write).
    C(zone.read) also lets cf look up the zones. Without C(account:read), O(account_id) must be set.
options:
  _terms:
    description: One or more zone names. A single token covers all of them.
    type: list
    elements: str
    required: true
  permissions:
    description:
      - Names of zone-level permission groups, exactly as Cloudflare spells them.
      - The default only allows reading. Ask for write permissions, such as C(DNS Write), explicitly.
    type: list
    elements: str
    default: [Zone Read]
  permission_ids:
    description:
      - Permission group IDs to use instead of O(permissions).
      - Use this if the login is not allowed to list permission groups.
    type: list
    elements: str
  account_id:
    description: Cloudflare account ID. Needed if the login can reach several accounts.
    type: str
    env:
      - name: CLOUDFLARE_ACCOUNT_ID
  profile:
    description: The cf auth profile to use.
    type: str
    env:
      - name: CLOUDFLARE_AUTH_PROFILE
  lifetime:
    description: Lifetime of a new token, in seconds.
    type: int
    default: 28800
  min_left:
    description: Replace a cached token with fewer than this many seconds left.
    type: int
    default: 300
  token_name:
    description: Name shown for the token in Cloudflare.
    type: str
    default: ansible-temp
  cache_dir:
    description:
      - Directory for cached tokens. Files are readable only by the current user.
      - Defaults to C($XDG_CACHE_HOME/fredrikekre.cloudflare_auth) if E(XDG_CACHE_HOME) is an absolute
        path, otherwise C(~/.cache/fredrikekre.cloudflare_auth).
    type: path
  executable:
    description: Name or path of the cf command.
    type: str
    default: cf
notes:
  - Tokens are cached in plain text.
  - The lookup removes E(CLOUDFLARE_API_TOKEN) and E(CF_API_TOKEN) from the environment
    passed to cf so an exported token cannot override the saved login. It also removes
    E(CLOUDFLARE_API_KEY), E(CLOUDFLARE_EMAIL), E(CF_API_KEY) and E(CF_EMAIL) as a precaution.
  - Profiles bound to a directory with C(cf auth activate) are not detected. Set O(profile) instead.
"""

EXAMPLES = r"""
- name: Create a DNS record
  community.general.cloudflare_dns:
    zone: example.com
    record: www
    type: A
    value: 192.0.2.10
    api_token: "{{ lookup('fredrikekre.cloudflare_auth.token', 'example.com', permissions=['Zone Read', 'DNS Write']) }}"

- name: List DNS records with a read-only token
  no_log: true
  ansible.builtin.uri:
    url: https://api.cloudflare.com/client/v4/zones?name=example.com
    headers:
      Authorization: "Bearer {{ lookup('fredrikekre.cloudflare_auth.token', 'example.com', permissions=['Zone Read', 'DNS Read']) }}"
"""

RETURN = r"""
_raw:
  description: The API token.
  type: list
  elements: str
"""

import hashlib
import json
import os
import subprocess
import tempfile
import time

from ansible.errors import AnsibleError
from ansible.plugins.lookup import LookupBase
from ansible_collections.fredrikekre.cloudflare_auth.plugins.plugin_utils.cf import cf_environment, default_cache_dir, default_config_dir
from ansible_collections.fredrikekre.cloudflare_auth.plugins.plugin_utils.locking import profile_lock, profile_name
from ansible.utils.display import Display

display = Display()

ZONE_RESOURCE = "com.cloudflare.api.account.zone"


class LookupModule(LookupBase):
    def _cf(self, *args):
        env = cf_environment()
        if self.get_option("account_id"):
            env["CLOUDFLARE_ACCOUNT_ID"] = self.get_option("account_id")
        command = [self.get_option("executable"), *args]
        if self.get_option("profile"):
            command += ["--profile", self.get_option("profile")]
        label = "cf " + " ".join(a for a in args[:4] if not a.startswith("-"))
        try:
            # Run outside the project so cf does not load a .env file from it.
            result = subprocess.run(
                command, env=env, cwd=self._cache_dir, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=120, check=False,
            )
        except FileNotFoundError as exc:
            raise AnsibleError("cf was not found. Install it with: npm install -g cf") from exc
        except subprocess.TimeoutExpired as exc:
            raise AnsibleError(f"{label} timed out") from exc
        if result.returncode != 0:
            # stdout is left out because it could hold a token.
            message = f"{label} failed: {result.stderr.strip()}"
            if "account ID" in result.stderr and not self.get_option("account_id"):
                message += (
                    "\ncf could not look up the account through the login (that needs the account:read"
                    " scope). Set the account_id option or CLOUDFLARE_ACCOUNT_ID instead."
                )
            elif "Unauthorized" in result.stderr or "403" in result.stderr:
                message += (
                    "\nThe cf login must have the account_api_tokens:create OAuth scope (cf 1.1.0 or later"
                    " asks for it by default; run `cf auth whoami` to see the scopes), plus scopes for the"
                    " requested permissions, and the user must be a Super Administrator or have the API"
                    " Token Provisioning role."
                )
            raise AnsibleError(message)
        try:
            return json.loads(result.stdout)
        except ValueError as exc:
            raise AnsibleError(f"{label} did not return JSON") from exc

    def _zone_id(self, name):
        args = ["zones", "list", "--name", name]
        if self.get_option("account_id"):
            args += ["--account-id", self.get_option("account_id")]
        matches = [z["id"] for z in self._cf(*args) if z.get("name") == name]
        if not matches:
            raise AnsibleError(f"Cloudflare zone not found: {name}")
        if len(matches) > 1:
            raise AnsibleError(f"Multiple Cloudflare zones named {name}. Set account_id to select the account.")
        return matches[0]

    def _permission_ids(self, names):
        groups = {
            group["name"]: group["id"]
            for group in self._cf("accounts", "tokens", "permission-groups", "list")
            if ZONE_RESOURCE in group.get("scopes", [])
        }
        missing = [name for name in names if name not in groups]
        if missing:
            raise AnsibleError(f"Unknown zone-level Cloudflare permissions: {', '.join(missing)}")
        return [groups[name] for name in names]

    def _read_cache(self, path):
        try:
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
            if data["expires"] - time.time() > self.get_option("min_left"):
                return data["token"]
        except (OSError, ValueError, KeyError, TypeError):
            pass
        return None

    def _write_cache(self, path, data):
        # mkstemp creates the file with mode 0600; replace makes the update atomic.
        descriptor, temporary = tempfile.mkstemp(dir=self._cache_dir)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(data, handle)
            os.replace(temporary, path)
        except BaseException:
            os.unlink(temporary)
            raise

    def _create(self, zones, permissions, permission_ids):
        ids = permission_ids or self._permission_ids(permissions)
        groups = [{"id": i} for i in ids]
        policies = [{
            "effect": "allow",
            "permission_groups": groups,
            "resources": {f"{ZONE_RESOURCE}.{self._zone_id(z)}": "*" for z in zones},
        }]
        expires = int(time.time()) + self.get_option("lifetime")
        result = self._cf(
            "accounts", "tokens", "create",
            "--name", self.get_option("token_name"),
            "--expires-on", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(expires)),
            "--policies", json.dumps(policies),
        )
        if not result.get("value"):
            raise AnsibleError("cf accounts tokens create did not return a token")
        return {"token": result["value"], "expires": expires}

    def run(self, terms, variables=None, **kwargs):
        self.set_options(var_options=variables, direct=kwargs)
        if self.get_option("min_left") < 0:
            raise AnsibleError("min_left must be non-negative")
        zones = sorted({str(term).strip().lower() for term in self._flatten(terms)})
        permissions = sorted(set(self.get_option("permissions")))
        permission_ids = sorted(set(self.get_option("permission_ids") or []))
        if not zones or not (permissions or permission_ids):
            raise AnsibleError("Give at least one zone and one permission")
        if self.get_option("lifetime") <= self.get_option("min_left"):
            raise AnsibleError("lifetime must be longer than min_left")

        profile_name(self.get_option("profile"))  # validate
        self._cache_dir = os.path.expanduser(self.get_option("cache_dir") or default_cache_dir())
        os.makedirs(self._cache_dir, mode=0o700, exist_ok=True)
        key = json.dumps([
            zones, permission_ids or permissions, self.get_option("account_id"), self.get_option("profile"),
            self.get_option("lifetime"), self.get_option("token_name"), default_config_dir(),
        ])
        path = os.path.join(self._cache_dir, hashlib.sha256(key.encode()).hexdigest() + ".json")

        # The per-profile lock stops parallel lookups from each creating a token, and from
        # running cf with the same login at the same time (which could make cf renew it twice).
        with profile_lock(self.get_option("profile")):
            token = self._read_cache(path)
            if token is None:
                display.vv(f"Creating a Cloudflare token for {', '.join(zones)}")
                data = self._create(zones, permissions, permission_ids)
                self._write_cache(path, data)
                token = data["token"]
        return [token]
