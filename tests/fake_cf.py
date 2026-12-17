"""A stand-in for the cf CLI, used by the tests.

Every call is appended to $FAKE_CF_STATE/calls.jsonl. Behaviour is read from
$FAKE_CF_STATE/config.json:

  zones:   list of {"name", "id", "account_id"} returned by `cf zones list`
  groups:  list of {"name", "id", "scopes"} returned by `cf accounts tokens permission-groups list`
  fail:    {"<command>": "<stderr>"} makes that command exit 1 with the given stderr
  sleep:   seconds to sleep in every call (to provoke races)
  renewed_scopes: replacement scopes after a successful renewal
  renew:   false makes `cf auth whoami` leave an expired login alone
"""
import datetime
import json
import os
import sys
import time

state = os.environ["FAKE_CF_STATE"]
with open(os.path.join(state, "config.json"), encoding="utf-8") as handle:
    config = json.load(handle)

argv = sys.argv[1:]
words = [a for a in argv if not a.startswith("--")]
command = None
for candidate in ("auth whoami", "zones list", "accounts tokens permission-groups list", "accounts tokens create"):
    if " ".join(words).startswith(candidate):
        command = candidate
        break

start = time.time()
time.sleep(config.get("sleep", 0))
with open(os.path.join(state, "calls.jsonl"), "a", encoding="utf-8") as handle:
    handle.write(json.dumps({
        "command": command,
        "argv": argv,
        "cwd": os.getcwd(),
        # Record only the names of credentials passed to cf.
        "env_credentials": sorted(n for n in os.environ if n in (
            "CLOUDFLARE_API_TOKEN", "CF_API_TOKEN", "CLOUDFLARE_API_KEY", "CLOUDFLARE_EMAIL", "CF_API_KEY", "CF_EMAIL",
        )),
        "account_id": os.environ.get("CLOUDFLARE_ACCOUNT_ID"),
        "start": start,
        "end": time.time(),
    }) + "\n")

if command in config.get("fail", {}):
    sys.stderr.write(config["fail"][command])
    sys.exit(1)


def option(name):
    return argv[argv.index(name) + 1] if name in argv else None


if command == "zones list":
    zones = [z for z in config.get("zones", []) if z["name"] == option("--name")]
    if option("--account-id"):
        zones = [z for z in zones if z["account_id"] == option("--account-id")]
    print(json.dumps(zones))
elif command == "accounts tokens permission-groups list":
    print(json.dumps(config.get("groups", [])))
elif command == "accounts tokens create":
    print(json.dumps({"value": f"created-{len(open(os.path.join(state, 'calls.jsonl')).readlines())}"}))
elif command == "auth whoami":
    profile = option("--profile") or os.environ.get("CLOUDFLARE_AUTH_PROFILE", "default")
    # Same rule as cf: $XDG_CONFIG_HOME, else ~/Library/Preferences on macOS, else ~/.config
    config_home = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser(
        "~/Library/Preferences" if sys.platform == "darwin" else "~/.config")
    login_path = os.path.join(config_home, "cloudflare", "config", f"{profile}.json")
    if os.path.exists(login_path) and config.get("renew", True):
        with open(login_path, encoding="utf-8") as handle:
            login = json.load(handle)
        expires = datetime.datetime.fromisoformat(login["expiration_time"].replace("Z", "+00:00"))
        now = datetime.datetime.now(datetime.timezone.utc)
        if expires <= now:
            login["oauth_token"] = "renewed-token"
            if "renewed_scopes" in config:
                login["scopes"] = config["renewed_scopes"]
            login["expiration_time"] = (now + datetime.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
            with open(login_path, "w", encoding="utf-8") as handle:
                json.dump(login, handle)
    print(json.dumps({"authenticated": True}))
else:
    sys.stderr.write(f"fake cf: unknown command {argv}\n")
    sys.exit(2)
