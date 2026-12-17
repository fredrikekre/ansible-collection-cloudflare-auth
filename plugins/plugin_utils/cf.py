# Copyright (c) 2026 Fredrik Ekre
# MIT License (see LICENSE)
from __future__ import annotations

import os
import sys

# API tokens override the saved login. Strip global key credentials too as a precaution.
CREDENTIAL_VARIABLES = (
    "CLOUDFLARE_API_TOKEN",
    "CF_API_TOKEN",
    "CLOUDFLARE_API_KEY",
    "CLOUDFLARE_EMAIL",
    "CF_API_KEY",
    "CF_EMAIL",
)


def cf_environment():
    """Use the saved cf login even when the caller has exported other credentials."""
    env = os.environ.copy()
    for name in CREDENTIAL_VARIABLES:
        env.pop(name, None)
    return env


def default_cache_dir():
    """Use the XDG cache directory only when it is an absolute path."""
    cache_home = os.environ.get("XDG_CACHE_HOME", "")
    if not os.path.isabs(cache_home):
        cache_home = os.path.expanduser("~/.cache")
    return os.path.join(cache_home, "fredrikekre.cloudflare_auth")


def default_config_dir():
    """The directory where cf keeps its configuration, found the same way as cf does it.

    $XDG_CONFIG_HOME/cloudflare if XDG_CONFIG_HOME is set, otherwise
    ~/Library/Preferences/cloudflare on macOS and ~/.config/cloudflare elsewhere.
    """
    config_home = os.environ.get("XDG_CONFIG_HOME")
    if not config_home:
        if sys.platform == "darwin":
            config_home = os.path.join(os.path.expanduser("~"), "Library", "Preferences")
        else:
            config_home = os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(config_home, "cloudflare")
