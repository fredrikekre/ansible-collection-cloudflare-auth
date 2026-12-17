# Copyright (c) 2026 Fredrik Ekre
# MIT License (see LICENSE)
from __future__ import annotations

import contextlib
import fcntl
import os
import re

from ansible.errors import AnsibleError


def profile_name(profile):
    """The cf profile name, with None meaning the default profile."""
    profile = profile or "default"
    if not re.fullmatch(r"[A-Za-z0-9_-]+", profile):
        raise AnsibleError(f"Invalid cf profile name: {profile!r}")
    return profile


@contextlib.contextmanager
def profile_lock(profile):
    """Hold an exclusive lock for a cf profile.

    Everything that reads the cf login of a profile or runs cf with it takes this lock, so that
    parallel lookups (Ansible forks, or both lookups of this collection) never make cf renew the
    same login at the same time. The lock is released when the file is closed, also if the
    process dies. cf commands run outside Ansible do not take it.
    """
    # Processes with different XDG_CACHE_HOME or cache_dir values can share a cf login.
    directory = os.path.expanduser("~/.cache/fredrikekre.cloudflare_auth/locks")
    os.makedirs(directory, mode=0o700, exist_ok=True)
    with open(os.path.join(directory, f"{profile_name(profile)}.lock"), "a", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield
