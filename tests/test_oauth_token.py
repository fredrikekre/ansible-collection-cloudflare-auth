"""Tests for the fredrikekre.cloudflare_auth.oauth_token lookup."""
from __future__ import annotations

import json

from conftest import ENV_CREDENTIALS, failure


def lookup(env, *args):
    options = ", ".join(["executable=" + repr(str(env.cf)), *args])
    return f"lookup('fredrikekre.cloudflare_auth.oauth_token', {options})"


def test_returns_valid_token_without_running_cf(env):
    login = env.write_login()
    before = login.read_text()
    assert env.lookup_one(lookup(env)) == "oauth-token"
    assert env.calls() == []
    assert login.read_text() == before


def test_named_profile(env):
    env.write_login("ansible", token="profile-token")
    assert env.lookup_one(lookup(env, "profile='ansible'")) == "profile-token"
    assert env.lookup_one(lookup(env), env={"CLOUDFLARE_AUTH_PROFILE": "ansible"}) == "profile-token"


def test_expired_token_is_renewed_by_cf(env):
    env.extra_env.update(ENV_CREDENTIALS)
    env.write_login(seconds_left=-10)
    assert env.lookup_one(lookup(env, "profile='default'"), env={"CLOUDFLARE_AUTH_PROFILE": "other"}) == "renewed-token"
    (call,) = env.calls()
    assert call["argv"] == ["auth", "whoami", "--profile", "default"]
    assert call["env_credentials"] == []


def test_expired_token_of_named_profile(env):
    env.write_login("ansible", seconds_left=-10)
    assert env.lookup_one(lookup(env, "profile='ansible'")) == "renewed-token"
    (call,) = env.calls()
    assert call["argv"] == ["auth", "whoami", "--profile", "ansible"]


def test_renewal_uses_config_dir(env):
    login = env.write_login(seconds_left=-10)
    custom = env.home / "custom" / "cloudflare"
    (custom / "config").mkdir(parents=True)
    (custom / "config" / login.name).write_text(login.read_text())
    assert env.lookup_one(lookup(env, f"config_dir={str(custom)!r}")) == "renewed-token"
    assert json.loads(login.read_text())["oauth_token"] == "oauth-token"


def test_renewed_token_must_still_have_required_scopes(env):
    env.write_login(seconds_left=-10, scopes=["zone:read", "dns_records:edit"])
    env.config["renewed_scopes"] = ["zone:read"]
    message = failure(env.lookup_one(lookup(env, "scopes=['dns_records:edit']")))
    assert "missing the scopes dns_records:edit" in message


def test_renewal_failure(env):
    env.write_login("ansible", seconds_left=-10, scopes=["offline_access", "zone:read", "dns_records:read"])
    env.config["renew"] = False
    message = failure(env.lookup_one(lookup(env, "profile='ansible'")))
    assert "cf could not renew the expired login for profile 'ansible'" in message
    assert "cf auth create ansible --scopes dns_records:read zone:read" in message


def test_almost_expired_token_fails_without_running_cf(env):
    assert "min_left must be non-negative" in failure(env.lookup_one(lookup(env, "min_left=-1")))
    env.write_login(seconds_left=30)
    message = failure(env.lookup_one(lookup(env)))
    assert "expires in" in message and "cf auth login --force" in message
    assert env.calls() == []
    assert env.lookup_one(lookup(env, "min_left=10")) == "oauth-token"


def test_missing_scopes_default_profile(env):
    env.write_login(scopes=["zone:read"])
    message = failure(env.lookup_one(lookup(env, "scopes=['zone:read', 'dns_records:edit']")))
    assert "missing the scopes dns_records:edit" in message
    # Never suggest narrowing the default login with --scopes
    assert "cf auth login --force" in message and "--scopes" not in message


def test_missing_scopes_named_profile_keeps_existing_scopes(env):
    env.write_login("ansible", scopes=["offline_access", "zone:read", "dns_records:read"])
    message = failure(env.lookup_one(lookup(env, "profile='ansible'", "scopes=['dns_records:edit']")))
    assert "cf auth create ansible --scopes dns_records:edit dns_records:read zone:read" in message


def test_no_login(env):
    message = failure(env.lookup_one(lookup(env, "profile='nope'")))
    assert "No cf login found" in message
    assert "cf auth create nope --scopes <the scopes you need>" in message


def test_login_without_token(env):
    env.write_login(token="")
    assert "has no OAuth token" in failure(env.lookup_one(lookup(env)))


def test_encrypted_login_is_not_supported(env):
    path = env.write_login()
    path.with_suffix(".enc").write_text("{}")
    assert "encrypted, which is not supported" in failure(env.lookup_one(lookup(env)))


def test_invalid_profile_name(env):
    assert "Invalid cf profile name" in failure(env.lookup_one(lookup(env, "profile='../x'")))


def test_missing_cf(env):
    env.write_login(seconds_left=-10)
    message = failure(env.lookup_one("lookup('fredrikekre.cloudflare_auth.oauth_token', executable='/nonexistent/cf')"))
    assert "cf was not found" in message


def test_parallel_lookups_renew_once(env):
    env.write_login(seconds_left=-10)
    env.config["sleep"] = 0.3
    assert env.lookup(lookup(env), hosts=8) == ["renewed-token"] * 8
    assert len(env.calls("auth whoami")) == 1


def test_lookups_share_the_profile_lock(env):
    # A token lookup and an oauth_token lookup on the same profile never run cf at the same time
    env.write_login(seconds_left=-10)
    env.config["sleep"] = 0.2
    token = f"lookup('fredrikekre.cloudflare_auth.token', 'example.com', executable={str(env.cf)!r})"
    env.lookup(f"[{token}, {lookup(env)}]", hosts=6)
    calls = sorted(env.calls(), key=lambda c: c["start"])
    assert {c["command"] for c in calls} == {
        "auth whoami", "zones list", "accounts tokens permission-groups list", "accounts tokens create",
    }
    for a, b in zip(calls, calls[1:]):
        assert a["end"] <= b["start"], (a, b)


def test_login_file_is_never_written(env):
    env.write_login(seconds_left=30)
    login = env.login_path()
    before = json.loads(login.read_text())
    failure(env.lookup_one(lookup(env)))
    assert json.loads(login.read_text()) == before


def test_expiry_formats(env):
    # cf's format (with Z) and an explicit offset are both understood, also on Python 3.10
    env.write_login(expiration_time="2999-01-01T00:00:00.000Z")
    assert env.lookup_one(lookup(env)) == "oauth-token"
    env.write_login(expiration_time="2999-01-01T00:00:00+00:00")
    assert env.lookup_one(lookup(env)) == "oauth-token"
    # Without a time zone, UTC is assumed
    env.write_login(expiration_time="2999-01-01T00:00:00")
    assert env.lookup_one(lookup(env)) == "oauth-token"
    assert env.calls() == []


def test_missing_or_invalid_expiry_counts_as_expired(env):
    for value in (None, "not a time", 12345):
        env.write_login(expiration_time=value)
        env.config["renew"] = False
        assert "could not renew" in failure(env.lookup_one(lookup(env)))
    assert len(env.calls("auth whoami")) == 3


def test_login_and_renewal_follow_xdg_config_home(env):
    xdg = env.home / "xdg"
    login = xdg / "cloudflare" / "config" / "default.json"
    login.parent.mkdir(parents=True)
    env.write_login(seconds_left=-10)
    env.login_path().rename(login)
    assert env.lookup_one(lookup(env), env={"XDG_CONFIG_HOME": str(xdg)}) == "renewed-token"
    assert json.loads(login.read_text())["oauth_token"] == "renewed-token"
    assert not env.login_path().exists()
