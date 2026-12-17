"""Tests for plugins/plugin_utils/cf.py, imported directly (it does not depend on Ansible)."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

from conftest import ENV_CREDENTIALS

spec = importlib.util.spec_from_file_location(
    "cf_utils", Path(__file__).resolve().parent.parent / "plugins" / "plugin_utils" / "cf.py")
cf_utils = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cf_utils)


@pytest.mark.parametrize(("platform", "xdg", "expected"), [
    ("linux", None, "/home/u/.config/cloudflare"),
    ("darwin", None, "/home/u/Library/Preferences/cloudflare"),
    ("linux", "/xdg", "/xdg/cloudflare"),
    ("darwin", "/xdg", "/xdg/cloudflare"),
    ("linux", "", "/home/u/.config/cloudflare"),
])
def test_default_config_dir(monkeypatch, platform, xdg, expected):
    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setenv("HOME", "/home/u")
    if xdg is None:
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    else:
        monkeypatch.setenv("XDG_CONFIG_HOME", xdg)
    assert cf_utils.default_config_dir() == expected


@pytest.mark.parametrize(("xdg", "expected"), [
    (None, "/home/u/.cache/fredrikekre.cloudflare_auth"),
    ("", "/home/u/.cache/fredrikekre.cloudflare_auth"),
    ("relative/cache", "/home/u/.cache/fredrikekre.cloudflare_auth"),
    ("/xdg", "/xdg/fredrikekre.cloudflare_auth"),
])
@pytest.mark.parametrize("platform", ["linux", "darwin"])
def test_default_cache_dir(monkeypatch, platform, xdg, expected):
    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setenv("HOME", "/home/u")
    if xdg is None:
        monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    else:
        monkeypatch.setenv("XDG_CACHE_HOME", xdg)
    assert cf_utils.default_cache_dir() == expected


def test_cf_environment_drops_credentials(monkeypatch):
    for name, value in ENV_CREDENTIALS.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("CLOUDFLARE_ACCOUNT_ID", "acc-1")
    env = cf_utils.cf_environment()
    assert not set(ENV_CREDENTIALS) & set(env)
    assert env["CLOUDFLARE_ACCOUNT_ID"] == "acc-1"
