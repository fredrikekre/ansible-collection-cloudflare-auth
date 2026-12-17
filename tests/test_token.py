"""Tests for the fredrikekre.cloudflare_auth.token lookup."""
from __future__ import annotations

import json
import os
import time

from conftest import ENV_CREDENTIALS, failure


def lookup(env, *args):
    # Zones (positional) must come before the options (keywords)
    zones = [a for a in args if "=" not in a]
    options = [a for a in args if "=" in a]
    arguments = ", ".join(["'fredrikekre.cloudflare_auth.token'", *zones, "executable=" + repr(str(env.cf)), *options])
    return f"lookup({arguments})"


def test_creates_read_only_token_by_default(env):
    assert env.lookup_one(lookup(env, "'example.com'")).startswith("created-")
    (create,) = env.calls("accounts tokens create")
    policies = json.loads(create["argv"][create["argv"].index("--policies") + 1])
    assert policies == [{
        "effect": "allow",
        "permission_groups": [{"id": "id-zone-read"}],
        "resources": {"com.cloudflare.api.account.zone.zone-1": "*"},
    }]
    assert create["argv"][create["argv"].index("--name") + 1] == "ansible-temp"
    # cf runs outside the project directory, and never with CLOUDFLARE_API_TOKEN
    assert all(c["env_credentials"] == [] for c in env.calls())


def test_expires_on_follows_lifetime(env):
    before = time.time()
    env.lookup_one(lookup(env, "'example.com'", "lifetime=3600"))
    (create,) = env.calls("accounts tokens create")
    expires = create["argv"][create["argv"].index("--expires-on") + 1]
    expires = time.mktime(time.strptime(expires, "%Y-%m-%dT%H:%M:%SZ")) - time.timezone
    assert before + 3600 - 5 <= expires <= time.time() + 3600 + 5


def test_permissions_and_zones(env):
    env.lookup_one(lookup(env, "'example.com'", "'Example.ORG'", "permissions=['DNS Write', 'Zone Read']"))
    (create,) = env.calls("accounts tokens create")
    (policy,) = json.loads(create["argv"][create["argv"].index("--policies") + 1])
    assert sorted(g["id"] for g in policy["permission_groups"]) == ["id-dns-write", "id-zone-read"]
    assert set(policy["resources"]) == {
        "com.cloudflare.api.account.zone.zone-1",
        "com.cloudflare.api.account.zone.zone-2",
    }


def test_permission_ids_skip_listing_groups(env):
    env.lookup_one(lookup(env, "'example.com'", "permission_ids=['custom-id']"))
    assert env.calls("accounts tokens permission-groups list") == []
    (create,) = env.calls("accounts tokens create")
    (policy,) = json.loads(create["argv"][create["argv"].index("--policies") + 1])
    assert policy["permission_groups"] == [{"id": "custom-id"}]


def test_token_is_cached(env):
    first = env.lookup_one(lookup(env, "'example.com'"))
    second = env.lookup_one(lookup(env, "'example.com'"))
    assert first == second
    assert len(env.calls("accounts tokens create")) == 1
    cache = env.home / ".cache" / "fredrikekre.cloudflare_auth"
    (cached,) = cache.glob("*.json")
    assert oct(cached.stat().st_mode & 0o777) == "0o600"
    assert oct(cache.stat().st_mode & 0o777) == "0o700"


def test_different_permissions_or_profiles_get_different_tokens(env):
    env.lookup_one(lookup(env, "'example.com'"))
    env.lookup_one(lookup(env, "'example.com'", "permissions=['DNS Read']"))
    env.lookup_one(lookup(env, "'example.com'", "profile='other'"))
    assert len(env.calls("accounts tokens create")) == 3


def test_cache_is_separate_per_cf_config_dir(env):
    expression = lookup(env, "'example.com'")
    first = env.lookup_one(expression)
    other = env.lookup_one(expression, env={"XDG_CONFIG_HOME": str(env.home / "other")})
    assert other != first
    assert env.lookup_one(expression) == first
    assert len(env.calls("accounts tokens create")) == 2


def test_cache_respects_lifetime_and_token_name(env):
    first = env.lookup_one(lookup(env, "'example.com'"))
    short = env.lookup_one(lookup(env, "'example.com'", "lifetime=600"))
    named = env.lookup_one(lookup(env, "'example.com'", "token_name='deploy'"))
    assert len({first, short, named}) == 3
    assert len(env.calls("accounts tokens create")) == 3


def test_token_close_to_expiry_is_replaced(env):
    expression = lookup(env, "'example.com'")
    first = env.lookup_one(expression)
    (cached,) = (env.home / ".cache" / "fredrikekre.cloudflare_auth").glob("*.json")
    cached.write_text(json.dumps({"token": first, "expires": time.time() + 100}))
    assert env.lookup_one(lookup(env, "'example.com'", "min_left=10")) == first
    assert env.lookup_one(expression) != first
    assert len(env.calls("accounts tokens create")) == 2


def test_profile_and_account_from_environment(env):
    env.lookup_one(lookup(env, "'example.com'"), env={
        "CLOUDFLARE_AUTH_PROFILE": "ansible-tokens", "CLOUDFLARE_ACCOUNT_ID": "acc-1", **ENV_CREDENTIALS,
    })
    for call in env.calls():
        assert call["argv"][-2:] == ["--profile", "ansible-tokens"]
        assert call["account_id"] == "acc-1"
        assert call["env_credentials"] == []


def test_no_profile_option_means_no_profile_flag(env):
    env.lookup_one(lookup(env, "'example.com'"))
    assert all("--profile" not in c["argv"] for c in env.calls())


def test_same_zone_name_in_multiple_accounts(env):
    env.config["zones"].append({"name": "example.com", "id": "zone-3", "account_id": "acc-2"})
    assert "Set account_id" in failure(env.lookup_one(lookup(env, "'example.com'")))
    assert env.calls("accounts tokens create") == []

    env.lookup_one(lookup(env, "'example.com'", "account_id='acc-2'"))
    (create,) = env.calls("accounts tokens create")
    (policy,) = json.loads(create["argv"][create["argv"].index("--policies") + 1])
    assert policy["resources"] == {"com.cloudflare.api.account.zone.zone-3": "*"}


def test_unknown_zone(env):
    assert "Cloudflare zone not found: example.net" in failure(env.lookup_one(lookup(env, "'example.net'")))


def test_unknown_or_account_level_permission(env):
    message = failure(env.lookup_one(lookup(env, "'example.com'", "permissions=['Nope', 'Account Settings Read']")))
    assert "Unknown zone-level Cloudflare permissions: Nope, Account Settings Read" in message or \
        "Unknown zone-level Cloudflare permissions: Account Settings Read, Nope" in message
    assert env.calls("accounts tokens create") == []


def test_invalid_arguments(env):
    assert "min_left must be non-negative" in failure(env.lookup_one(lookup(env, "'example.com'", "min_left=-1")))
    assert "Give at least one zone" in failure(env.lookup_one(lookup(env)))
    assert "lifetime must be longer than min_left" in failure(
        env.lookup_one(lookup(env, "'example.com'", "lifetime=10", "min_left=10")))
    assert "Invalid cf profile name" in failure(env.lookup_one(lookup(env, "'example.com'", "profile='../x'")))


def test_scope_error_hint(env):
    env.config["fail"] = {"accounts tokens create": "[1001] The OAuth session does not include the scopes ... 403"}
    message = failure(env.lookup_one(lookup(env, "'example.com'")))
    assert "cf accounts tokens create failed" in message
    assert "account_api_tokens:create" in message


def test_account_error_hint(env):
    env.config["fail"] = {"zones list": "Failed to automatically retrieve account IDs for the logged in user."}
    message = failure(env.lookup_one(lookup(env, "'example.com'")))
    assert "CLOUDFLARE_ACCOUNT_ID" in message


def test_failed_create_is_not_cached(env):
    env.config["fail"] = {"accounts tokens create": "boom"}
    failure(env.lookup_one(lookup(env, "'example.com'")))
    del env.config["fail"]
    assert env.lookup_one(lookup(env, "'example.com'")).startswith("created-")


def test_missing_cf(env):
    message = failure(env.lookup_one("lookup('fredrikekre.cloudflare_auth.token', 'example.com', executable='/nonexistent/cf')"))
    assert "cf was not found" in message


def test_parallel_lookups_create_one_token_each(env):
    env.config["sleep"] = 0.2
    values = env.lookup(
        f"[{lookup(env, repr('example.com'))}, {lookup(env, repr('example.com'), 'permissions=[' + repr('DNS Write') + ']')}]",
        hosts=8,
    )
    assert len({tuple(v) for v in values}) == 1, values
    assert len(env.calls("accounts tokens create")) == 2
    # The per-profile lock means cf never runs twice at the same time
    calls = sorted(env.calls(), key=lambda c: c["start"])
    for a, b in zip(calls, calls[1:]):
        assert a["end"] <= b["start"], (a, b)
    assert os.path.exists(env.home / ".cache" / "fredrikekre.cloudflare_auth" / "locks" / "default.lock")


def test_xdg_cache_home_moves_only_the_token_cache(env):
    xdg = env.home / "xdg-cache"
    expression = lookup(env, "'example.com'")
    first = env.lookup_one(expression, env={"XDG_CACHE_HOME": str(xdg)})
    assert len(list((xdg / "fredrikekre.cloudflare_auth").glob("*.json"))) == 1
    assert not (xdg / "fredrikekre.cloudflare_auth" / "locks").exists()
    default = env.home / ".cache" / "fredrikekre.cloudflare_auth"
    assert (default / "locks" / "default.lock").exists()
    assert not list(default.glob("*.json"))
    # Same XDG_CACHE_HOME: cached; default location: a separate cache
    assert env.lookup_one(expression, env={"XDG_CACHE_HOME": str(xdg)}) == first
    assert env.lookup_one(expression) != first
    assert len(env.calls("accounts tokens create")) == 2


def test_explicit_cache_dir(env):
    custom = env.home / "custom-cache"
    env.lookup_one(lookup(env, "'example.com'", f"cache_dir={str(custom)!r}"))
    assert len(list(custom.glob("*.json"))) == 1
    # The locks stay in the default cache directory
    assert (env.home / ".cache" / "fredrikekre.cloudflare_auth" / "locks" / "default.lock").exists()
