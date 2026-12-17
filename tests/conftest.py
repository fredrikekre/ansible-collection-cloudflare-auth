"""Test helpers: run the lookups through the real `ansible` command against a fake cf.

Each test gets its own HOME, so the cf login (~/.config/cloudflare, or
~/Library/Preferences/cloudflare on macOS), the token cache and the
locks (~/.cache/fredrikekre.cloudflare_auth) all live in a temporary directory. XDG_* variables are not
passed on unless a test sets them.
"""
from __future__ import annotations

import datetime
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
ANSIBLE = shutil.which("ansible", path=os.path.dirname(sys.executable)) or shutil.which("ansible")

ZONE_RESOURCE = "com.cloudflare.api.account.zone"

# Credentials the lookups remove before running cf
ENV_CREDENTIALS = {
    "CLOUDFLARE_API_TOKEN": "token", "CF_API_TOKEN": "legacy-token",
    "CLOUDFLARE_API_KEY": "key", "CLOUDFLARE_EMAIL": "user@example.com",
    "CF_API_KEY": "legacy-key", "CF_EMAIL": "legacy@example.com",
}
GROUPS = [
    {"name": name, "id": f"id-{name.lower().replace(' ', '-')}", "scopes": [ZONE_RESOURCE]}
    for name in ("Zone Read", "DNS Read", "DNS Write")
] + [{"name": "Account Settings Read", "id": "id-account", "scopes": ["com.cloudflare.api.account"]}]


@pytest.fixture(scope="session")
def collections_path(tmp_path_factory):
    path = tmp_path_factory.mktemp("collections")
    target = path / "ansible_collections" / "fredrikekre"
    target.mkdir(parents=True)
    (target / "cloudflare_auth").symlink_to(REPO)
    return path


class Env:
    def __init__(self, tmp_path, collections_path):
        self.home = tmp_path / "home"
        self.home.mkdir()
        self.state = tmp_path / "state"
        self.state.mkdir()
        self.cf = tmp_path / "bin" / "cf"
        self.cf.parent.mkdir()
        self.cf.write_text(f"#!{sys.executable}\n" + (REPO / "tests" / "fake_cf.py").read_text())
        self.cf.chmod(self.cf.stat().st_mode | stat.S_IEXEC)
        self.collections_path = collections_path
        self.config = {
            "zones": [
                {"name": "example.com", "id": "zone-1", "account_id": "acc-1"},
                {"name": "example.org", "id": "zone-2", "account_id": "acc-1"},
            ],
            "groups": GROUPS,
        }
        self.extra_env = {}

    # cf login files
    def login_path(self, profile="default"):
        return self.config_home() / "cloudflare" / "config" / f"{profile}.json"

    def config_home(self):
        # cf's default when XDG_CONFIG_HOME is not set (the tests do not pass it on)
        if sys.platform == "darwin":
            return self.home / "Library" / "Preferences"
        return self.home / ".config"

    def write_login(self, profile="default", seconds_left=3600, scopes=("zone:read",), token="oauth-token", **extra):
        expires = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=seconds_left)
        login = {
            "oauth_token": token,
            "expiration_time": expires.strftime("%Y-%m-%dT%H:%M:%S.") + f"{expires.microsecond // 1000:03d}Z",
            "refresh_token": "refresh",
            "scopes": list(scopes),
            **extra,
        }
        path = self.login_path(profile)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(login))
        return path

    # fake cf call log
    def calls(self, command=None):
        path = self.state / "calls.jsonl"
        if not path.exists():
            return []
        calls = [json.loads(line) for line in path.read_text().splitlines()]
        return [c for c in calls if command is None or c["command"] == command]

    def lookup(self, expression, hosts=1, env=None):
        """Evaluate `expression` (a Jinja expression) on `hosts` hosts in parallel.

        Returns a list with, for each host, either the value or an AnsibleFailure.
        """
        (self.state / "config.json").write_text(json.dumps(self.config))
        environment = {
            "PATH": os.environ["PATH"],
            "HOME": str(self.home),
            "FAKE_CF_STATE": str(self.state),
            "ANSIBLE_COLLECTIONS_PATH": str(self.collections_path),
            "ANSIBLE_CONFIG": str(self.home / "no-ansible.cfg"),
            "ANSIBLE_LOCALHOST_WARNING": "0",
            "ANSIBLE_DEPRECATION_WARNINGS": "0",
            "ANSIBLE_NOCOLOR": "1",
            "PYTHONWARNINGS": "ignore",
            "ANSIBLE_PYTHON_INTERPRETER": sys.executable,
            **self.extra_env,
            **(env or {}),
        }
        names = [f"host{i}" for i in range(hosts)]
        result = subprocess.run(
            [ANSIBLE, "all", "-i", ",".join(names) + ",", "-c", "local", "-f", str(hosts),
             "-o", "-m", "ansible.builtin.debug", "-a", f"msg={{{{ {expression} }}}}"],
            env=environment, cwd=self.home, capture_output=True, text=True, check=False,
        )
        # With -o every host gets one line: `<host> | SUCCESS => {...}` or `<host> | FAILED! => {...}`
        results = {}
        for line in result.stdout.splitlines():
            match = re.match(r"^(\S+) \| (\S+) => (\{.*\})$", line)
            if match:
                results[match[1]] = (match[2], json.loads(match[3]))
        missing = [n for n in names if n not in results]
        if missing:
            raise AssertionError(f"no result for {missing} from ansible:\n{result.stdout}\n{result.stderr}")
        return [
            AnsibleFailure(results[n][1]["msg"]) if results[n][0] != "SUCCESS" else results[n][1]["msg"]
            for n in names
        ]

    def lookup_one(self, expression, env=None):
        return self.lookup(expression, env=env)[0]


class AnsibleFailure:
    def __init__(self, message):
        self.message = message

    def __repr__(self):
        return f"AnsibleFailure({self.message!r})"


@pytest.fixture
def env(tmp_path, collections_path):
    return Env(tmp_path, collections_path)


def failure(value):
    assert isinstance(value, AnsibleFailure), f"expected a failure, got {value!r}"
    return value.message
