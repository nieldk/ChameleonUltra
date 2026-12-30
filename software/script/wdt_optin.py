"""Infer watchdog opt-in support from firmware revision strings."""

import os
import re
import subprocess

FIX_HASH = "a0104f6"
FIX_BUILD = (2, 8, 1, 133)  # git describe of FIX_HASH

_VERSION = re.compile(r"v(\d+)\.(\d+)(?:\.(\d+))?(?:-(\d+))?(?:-g([0-9a-f]+))?(?:-dirty)?")
_REV = re.compile(r"g([0-9a-f]{7,40})(?:-dirty)?")


def app_has_marker(git_version: str):
    """True/False from the app's version string, None if unparsable."""
    m = _VERSION.fullmatch(git_version.strip())
    if not m:
        return None
    return tuple(int(x or 0) for x in m.groups()[:4]) >= FIX_BUILD


def _git_descends(rev: str):
    try:
        rc = subprocess.run(["git", "merge-base", "--is-ancestor", FIX_HASH, rev],
                            cwd=os.path.dirname(os.path.abspath(__file__)),
                            capture_output=True, timeout=5).returncode
    except (OSError, subprocess.TimeoutExpired):
        return None
    return {0: True, 1: False}.get(rc)


def bootloader_has_optin(bl_rev: str, git_version: str):
    """True/False from the bootloader rev, None if it can't be told."""
    m = _REV.fullmatch(bl_rev.strip())
    if not m:
        return None
    rev = m.group(1)
    if rev.startswith(FIX_HASH):
        return True
    app = _VERSION.fullmatch(git_version.strip())
    if app and app.group(5) == rev:  # same commit as the app, which has a count
        return app_has_marker(git_version)
    return _git_descends(rev)


def word(state) -> str:
    return {True: "yes", False: "no", None: "unknown"}[state]
