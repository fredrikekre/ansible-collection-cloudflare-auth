# Copyright (c) 2026 Fredrik Ekre
# MIT License (see LICENSE)
from __future__ import annotations

DOCUMENTATION = r"""
name: oauth_token
author: Fredrik Ekre (@fredrikekre)
short_description: Get the short-lived Cloudflare OAuth token from a cf CLI login
description:
  - Returns the OAuth access token saved by C(cf auth login) (or C(cf auth create <profile>)),
    so that no long-lived API token is needed.
  - The token is valid for about an hour, and cf renews it (without a browser) the first time it
    is used after it has expired. If the token has expired the lookup runs C(cf auth whoami) so
    that cf renews it. The lookup itself never changes the cf login.
  - If the token is still valid but has less than O(min_left) seconds left the lookup fails, since
    cf can not renew it yet. Wait until it has expired, or log in again with C(cf auth login --force).
  - The token has all the OAuth scopes the login was given, and is not limited to particular
    zones. Use a separate cf profile that only has the scopes you need, see the examples.
requirements:
  - A login made with the C(cf) command (C(npm install -g cf)) on the control node.
options:
  _terms:
    description: Not used.
    type: list
    elements: str
  profile:
    description: The cf auth profile to use.
    type: str
    default: default
    env:
      - name: CLOUDFLARE_AUTH_PROFILE
  scopes:
    description:
      - OAuth scopes the login must have, for example C(zone:read) or C(dns_records:edit).
      - The lookup fails with a hint on how to log in again if any of them is missing.
      - This only checks the login, it does not limit the token.
    type: list
    elements: str
    default: []
  min_left:
    description:
      - Fail if the token has fewer than this many seconds left.
      - The lookup runs again for every task that uses it, so this only has to cover a single task.
    type: int
    default: 60
  config_dir:
    description:
      - The cf configuration directory. Logins are read from C(<config_dir>/config/<profile>.json).
      - Defaults to the directory cf itself uses, C($XDG_CONFIG_HOME/cloudflare) if E(XDG_CONFIG_HOME)
        is set, otherwise C(~/Library/Preferences/cloudflare) on macOS and C(~/.config/cloudflare)
        elsewhere.
      - Automatic renewal requires a directory named C(cloudflare) because cf looks for
        C(cloudflare) under E(XDG_CONFIG_HOME). Other directories work for unexpired logins.
    type: path
  executable:
    description: Name or path of the cf command, used to have cf renew an expired token.
    type: str
    default: cf
notes:
  - This reads the login file of cf. Logins stored encrypted (C(CLOUDFLARE_AUTH_USE_KEYRING))
    are not supported.
  - Profiles bound to a directory with C(cf auth activate) are not detected. Set O(profile) instead.
  - The lookup removes E(CLOUDFLARE_API_TOKEN) and E(CF_API_TOKEN) from the environment
    passed to cf so an exported token cannot override the saved login. It also removes
    E(CLOUDFLARE_API_KEY), E(CLOUDFLARE_EMAIL), E(CF_API_KEY) and E(CF_EMAIL) as a precaution.
"""

EXAMPLES = r"""
# One-time setup of a cf profile that can only read zones and edit DNS records:
#   cf auth create ansible --scopes zone:read dns_records:read dns_records:edit

- name: Create a DNS record
  community.general.cloudflare_dns:
    zone: example.com
    record: www
    type: A
    value: 192.0.2.10
    api_token: "{{ lookup('fredrikekre.cloudflare_auth.oauth_token', profile='ansible', scopes=['dns_records:edit']) }}"

- name: List zones
  no_log: true
  ansible.builtin.uri:
    url: https://api.cloudflare.com/client/v4/zones?name=example.com
    headers:
      Authorization: "Bearer {{ lookup('fredrikekre.cloudflare_auth.oauth_token', profile='ansible') }}"
"""

RETURN = r"""
_raw:
  description: The OAuth access token.
  type: list
  elements: str
"""

import datetime
import json
import os
import shlex
import subprocess

from ansible.errors import AnsibleError
from ansible.plugins.lookup import LookupBase
from ansible_collections.fredrikekre.cloudflare_auth.plugins.plugin_utils.cf import cf_environment, default_config_dir
from ansible_collections.fredrikekre.cloudflare_auth.plugins.plugin_utils.locking import profile_lock, profile_name
from ansible.utils.display import Display

display = Display()


def _seconds_left(login):
    try:
        # cf writes e.g. 2026-01-01T00:00:00.000Z; Python < 3.11 can not parse the Z suffix.
        expires = datetime.datetime.fromisoformat(login["expiration_time"].replace("Z", "+00:00"))
    except (KeyError, AttributeError, TypeError, ValueError):
        return 0
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=datetime.timezone.utc)
    return (expires - datetime.datetime.now(datetime.timezone.utc)).total_seconds()


class LookupModule(LookupBase):
    def _login_hint(self, login=None):
        """Suggest a login command that keeps the scopes the login already has."""
        profile = self.get_option("profile")
        if profile == "default":
            # Without --scopes cf asks for its default scopes, which is what a plain
            # `cf auth login` gives. Passing --scopes here would narrow the default login.
            return "Log in again with: cf auth login --force"
        # cf adds offline_access (needed for renewal) by itself.
        have = set((login or {}).get("scopes") or []) - {"offline_access"}
        scopes = sorted(have | set(self.get_option("scopes")))
        command = ["cf", "auth", "create", profile]
        if scopes:
            command += ["--scopes", *scopes]
        else:
            # Without --scopes cf would give the profile all of its default scopes.
            return f"Log in again with: {shlex.join(command)} --scopes <the scopes you need>"
        return f"Log in again with: {shlex.join(command)}"

    def _read(self, path, profile):
        try:
            with open(path, encoding="utf-8") as handle:
                login = json.load(handle)
        except FileNotFoundError:
            raise AnsibleError(f"No cf login found at {path}. {self._login_hint()}") from None
        except (OSError, ValueError) as exc:
            raise AnsibleError(f"Could not read the cf login at {path}: {exc}") from exc
        if not isinstance(login, dict) or not login.get("oauth_token"):
            raise AnsibleError(f"The cf login at {path} has no OAuth token. {self._login_hint()}")

        missing = [s for s in self.get_option("scopes") if s not in (login.get("scopes") or [])]
        if missing:
            raise AnsibleError(
                f"The cf login for profile {profile!r} is missing the scopes {', '.join(missing)}. "
                f"{self._login_hint(login)}"
            )
        return login

    def _renew(self, profile, config_dir):
        # Any cf command that uses the login renews an expired token.
        env = cf_environment()
        if os.path.basename(config_dir) != "cloudflare":
            raise AnsibleError("cf can only renew logins when config_dir ends in /cloudflare")
        env["XDG_CONFIG_HOME"] = os.path.dirname(config_dir)
        command = [self.get_option("executable"), "auth", "whoami", "--profile", profile]
        display.vv(f"Running {shlex.join(command)} to renew the expired cf login")
        try:
            # Run outside the project so cf does not load a .env file from it.
            subprocess.run(
                command, env=env, cwd=os.path.expanduser("~"), stdin=subprocess.DEVNULL,
                capture_output=True, timeout=120, check=False,
            )
        except FileNotFoundError as exc:
            raise AnsibleError("cf was not found. Install it with: npm install -g cf") from exc
        except subprocess.TimeoutExpired as exc:
            raise AnsibleError(f"{shlex.join(command)} timed out") from exc

    def run(self, terms, variables=None, **kwargs):
        self.set_options(var_options=variables, direct=kwargs)
        if self.get_option("min_left") < 0:
            raise AnsibleError("min_left must be non-negative")
        profile = profile_name(self.get_option("profile"))
        config_dir = os.path.abspath(os.path.expanduser(self.get_option("config_dir") or default_config_dir()))
        directory = os.path.join(config_dir, "config")
        path = os.path.join(directory, f"{profile}.json")
        if os.path.exists(os.path.join(directory, f"{profile}.enc")):
            raise AnsibleError(f"The cf login for profile {profile!r} is encrypted, which is not supported")

        # The per-profile lock stops parallel lookups from each running cf to renew the token.
        with profile_lock(profile):
            login = self._read(path, profile)

            left = _seconds_left(login)
            if left <= 0:
                self._renew(profile, config_dir)
                login = self._read(path, profile)
                left = _seconds_left(login)
                if left <= 0:
                    raise AnsibleError(
                        f"cf could not renew the expired login for profile {profile!r}. {self._login_hint(login)}"
                    )
            if left < self.get_option("min_left"):
                raise AnsibleError(
                    f"The cf login for profile {profile!r} expires in {int(left)} seconds, and cf can only "
                    f"renew it once it has expired. Try again in a minute. {self._login_hint(login)}"
                )
        return [login["oauth_token"]]
