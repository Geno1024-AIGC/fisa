#!/usr/bin/env python3
"""Derive the five-part fisa package version.

Format (see the org RULES/VERSION.md):

    <major>.<minor>.<env>.<pack>.<sha8>

* ``env`` is the repository's commit count (falling back to
  ``GITHUB_RUN_NUMBER`` only when Git history is unavailable, then ``0``).
* ``sha8`` is the short HEAD hash, lowercase.
* ``pack`` is the per-project/per-module build count returned by the org
  build-count service.  Every packaging build performs one ``POST .../builds``
  before the version is written; ``--no-bump`` (with optional ``--pack``) is
  the explicit offline override and never contacts the service.

Only network-level failures before the request is sent allow a local pending
entry (known total + pending entries).  HTTP errors, missing credentials and
a lost response after the request was sent are hard failures.  CI
(``GITHUB_ACTIONS=true``) never falls back to a local pending entry because a
runner's disk cannot replay it on a later build.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import socket
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent

# Functional version (base). Change only when the capability surface changes.
BASE_VERSION = "0.1"

PROJECT = "fisa"
MODULE = "web"

SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
HEX8_RE = re.compile(r"^[0-9a-fA-F]{8}$")


class BuildCountError(RuntimeError):
    """A build-count failure that must fail the packaging build."""


class NetworkUnreachable(BuildCountError):
    """The service could not be reached before any request was sent."""


class LostResponse(BuildCountError):
    """The POST may have reached the server, but no complete response arrived."""


@dataclass(frozen=True)
class Stamp:
    base: str
    env: str
    pack: str
    sha8: str

    @property
    def version(self) -> str:
        return f"{self.base}.{self.env}.{self.pack}.{self.sha8}"

    def as_dict(self) -> dict[str, str]:
        return {
            "base": self.base,
            "env": self.env,
            "pack": self.pack,
            "sha8": self.sha8,
            "version": self.version,
        }


def _git(root: Path, *args: str) -> str | None:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    value = proc.stdout.strip()
    return value or None


def git_env(root: Path) -> str:
    count = _git(root, "rev-list", "--count", "HEAD")
    if count and count.isdigit():
        return count
    run_number = os.environ.get("GITHUB_RUN_NUMBER", "").strip()
    if run_number.isdigit():
        return run_number
    return "0"


def git_sha8(root: Path) -> str:
    sha = _git(root, "rev-parse", "--short=8", "HEAD")
    if sha and HEX8_RE.fullmatch(sha):
        return sha.lower()
    return "00000000"


def _local_property(root: Path, key: str) -> str | None:
    path = root / "local.properties"
    if not path.is_file():
        return None
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    for raw in lines:
        line = raw.strip()
        if not line or line[0] in "#!":
            continue
        match = re.match(r"^([A-Za-z0-9_.-]+)\s*[=:]\s*(.*)$", line)
        if match and match.group(1) == key:
            value = match.group(2).strip()
            if value:
                return value
    return None


def setting(root: Path, key: str) -> str | None:
    """Environment first, then repository-root local.properties."""
    value = os.environ.get(key)
    if value and value.strip():
        return value.strip()
    return _local_property(root, key)


def _validate_segment(name: str, value: str) -> str:
    if not SEGMENT_RE.fullmatch(value):
        raise BuildCountError(
            f"build-count {name} must match [A-Za-z0-9._-]{{1,64}}: {value!r}"
        )
    return value


def module_endpoint(root: Path) -> str:
    base = setting(root, "BUILD_COUNT_URL")
    if not base:
        raise BuildCountError(
            "BUILD_COUNT_URL is required to count a packaging build: set the "
            f"environment variable or put it in {root / 'local.properties'}"
        )
    parsed = urlsplit(base)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise BuildCountError("BUILD_COUNT_URL must be an http(s) URL with a host")
    project = _validate_segment("project", PROJECT)
    module = _validate_segment("module", MODULE)
    path = parsed.path.rstrip("/")
    return (
        f"{parsed.scheme}://{parsed.netloc}{path}"
        f"/projects/{project}/modules/{module}"
    )


def _state_path(root: Path) -> Path:
    return root / ".gradle" / "build-count" / PROJECT / f"{MODULE}.state"


def _load_state(root: Path) -> tuple[int, int]:
    path = _state_path(root)
    if not path.is_file():
        return 0, 0
    try:
        fields = path.read_text(encoding="utf-8").split()
    except OSError as exc:
        raise BuildCountError(f"cannot read build-count state {path}: {exc}") from exc
    known = int(fields[0]) if len(fields) > 0 and fields[0].isdigit() else 0
    pending = int(fields[1]) if len(fields) > 1 and fields[1].isdigit() else 0
    return known, pending


def _write_state(root: Path, known: int, pending: int) -> None:
    path = _state_path(root)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"{known} {pending}\n", encoding="utf-8")
    except OSError as exc:
        raise BuildCountError(f"cannot write build-count state {path}: {exc}") from exc


def _post_build(root: Path) -> int:
    token = setting(root, "BUILD_COUNT_TOKEN")
    if not token:
        raise BuildCountError(
            "BUILD_COUNT_TOKEN is required to count a packaging build: set the "
            f"environment variable or put it in {root / 'local.properties'}"
        )
    endpoint = module_endpoint(root) + "/builds"
    parsed = urlsplit(endpoint)
    connection_cls = (
        http.client.HTTPSConnection
        if parsed.scheme == "https"
        else http.client.HTTPConnection
    )
    connection = connection_cls(parsed.hostname, parsed.port, timeout=10)
    request_path = parsed.path or "/"
    if parsed.query:
        request_path += "?" + parsed.query

    try:
        # A failure while connecting means no request bytes were sent, so the
        # build may safely be deferred locally.
        try:
            connection.connect()
        except (OSError, socket.timeout, http.client.HTTPException) as exc:
            raise NetworkUnreachable(
                f"build-count service unreachable at {parsed.scheme}://{parsed.netloc}: {exc}"
            ) from exc

        # From here on the server may already have counted the build.  Never
        # treat a transport failure as safely deferrable.
        try:
            connection.request(
                "POST",
                request_path,
                body=b"",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Length": "0",
                },
            )
            response = connection.getresponse()
            body = response.read()
        except (OSError, socket.timeout, http.client.HTTPException) as exc:
            raise LostResponse(
                "build-count POST was sent but no response came back; the count may "
                "or may not have been recorded. Check GET "
                f"{endpoint} before rebuilding."
            ) from exc

        if response.status != 201:
            error_body = body.decode("utf-8", errors="replace").strip()
            raise BuildCountError(
                f"build-count service returned HTTP {response.status}: {error_body}"
            )
        pack = body.decode("utf-8", errors="replace").strip()
        if not pack.isdigit():
            raise BuildCountError(
                f"build-count service returned a non-numeric pack: {pack!r}"
            )
        return int(pack)
    finally:
        connection.close()


def _defer(root: Path, known: int, pending: int, reason: Exception) -> str:
    """Record one unreported build locally; CI has no disk to replay it."""
    if os.environ.get("GITHUB_ACTIONS") == "true":
        raise BuildCountError(
            "build-count service unreachable, and a CI runner cannot replay the "
            "count later; fix the service or pass --no-bump. "
            f"Cause: {reason}"
        ) from reason
    _write_state(root, known, pending)
    estimate = known + pending
    print(
        f"warning: build-count service unreachable: counted locally as {estimate} "
        f"({pending} pending), will replay on the next reachable build. {reason}",
        file=sys.stderr,
    )
    return str(estimate)


def report_build(root: Path) -> str:
    """POST once for this packaging build (after replaying pending builds)."""
    known, pending = _load_state(root)

    while pending > 0:
        try:
            total = _post_build(root)
        except NetworkUnreachable as exc:
            return _defer(root, known, pending + 1, exc)
        known = total
        pending -= 1
        _write_state(root, known, pending)

    try:
        total = _post_build(root)
    except NetworkUnreachable as exc:
        return _defer(root, known, 1, exc)
    _write_state(root, total, 0)
    return str(total)


def stamp(
    root: Path = ROOT,
    *,
    bump: bool = True,
    pack_value: str | int | None = None,
) -> Stamp:
    """Return the version stamp, contacting the build-count service if bumping."""
    if bump:
        if pack_value is not None:
            raise BuildCountError("--pack requires --no-bump; normal builds get pack from the service")
        pack = report_build(root)
    else:
        pack = "0" if pack_value is None else str(pack_value)
        if not pack.isdigit():
            raise BuildCountError("--pack must be a non-negative integer")
    return Stamp(
        base=BASE_VERSION,
        env=git_env(root),
        pack=pack,
        sha8=git_sha8(root),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--no-bump", action="store_true", help="skip build-count POST")
    parser.add_argument("--pack", help="pack value to use with --no-bump (default 0)")
    parser.add_argument("--json", action="store_true", help="print stamp fields as JSON")
    parser.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    try:
        result = stamp(args.root, bump=not args.no_bump, pack_value=args.pack)
    except BuildCountError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result.as_dict(), ensure_ascii=False))
    else:
        print(result.version)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
