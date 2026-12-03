"""Install pinned xterm.js assets for local serving.

The dashboard never uses a CDN at runtime: these files are
downloaded once (pinned version below), verified against
PINNED sha256 hashes, and served from
`static/vendor/xterm/` by the dashboard server.

Usage (repository root, needs network ONCE)::

    python3 -m dashboard.install_assets
    python3 -m dashboard.install_assets --force
    python3 -m dashboard.install_assets --check

`--check` is offline: it verifies presence, sanity, and
(against the pinned hashes below, never the installer's own
manifest) the sha256 of already-installed files, and exits
nonzero when anything is missing or mismatched.

Security: downloads are verified BEFORE they are installed
atomically (temp file + os.replace, so a failed or partial
install never leaves a half-written asset in place), and a
checksum mismatch deletes the download and aborts. The
self-generated SHA256SUMS file is informational only and is
never trusted as a verification source.

xterm.js is MIT-licensed; the installer also fetches the
upstream LICENSE file, and `static/vendor/ATTRIBUTION.md`
records version, source URLs, and license.
"""

import argparse
import hashlib
import os
import sys
import tempfile
import urllib.request
from pathlib import Path

XTERM_VERSION = "5.5.0"
XTERM_BASE_URL = (
    f"https://cdn.jsdelivr.net/npm/@xterm/xterm@{XTERM_VERSION}"
)

# remote path -> (local name, sanity marker bytes)
XTERM_FILES = {
    "lib/xterm.js": ("xterm.js", b"Terminal"),
    "css/xterm.css": ("xterm.css", b".xterm"),
    "LICENSE": ("LICENSE", b"MIT"),
}

# Pinned SHA-256 (hex) of the exact upstream bytes for
# XTERM_VERSION above, keyed by LOCAL file name.
#
# BLOCKER (offline task environment): these pins are not
# yet filled because obtaining trustworthy values requires
# network access to the upstream release (plus out-of-band
# cross-checking), which this environment forbids. Do NOT
# invent checksums: install() refuses every download while
# a pin is missing, unless --allow-unpinned is passed for
# an explicit maintainer bootstrap (record the resulting
# digests from at least two independent fetches, verify
# them out-of-band, then hard-code them here).
KNOWN_SHA256: dict[str, str] = {
    # "xterm.js": "<64 lowercase hex>",
    # "xterm.css": "<64 lowercase hex>",
    # "LICENSE": "<64 lowercase hex>",
}

TIMEOUT_SECONDS = 60


def vendor_dir() -> Path:
    return (
        Path(__file__).resolve().parent.parent
        / "static"
        / "vendor"
        / "xterm"
    )


def _fetch(url: str) -> bytes:
    request = urllib.request.Request(
        url, headers={"User-Agent": "terminal-mcp-dashboard/1.0"}
    )
    with urllib.request.urlopen(
        request, timeout=TIMEOUT_SECONDS
    ) as response:
        status = getattr(response, "status", None)
        if status is not None and status != 200:
            raise RuntimeError(
                f"unexpected HTTP {status} for {url}"
            )
        return response.read()


def _verify_bytes(
    local: str, data: bytes, marker: bytes
) -> str:
    """Sanity + pinned-hash check. Returns hex digest."""
    if not data or marker not in data:
        raise RuntimeError(
            f"{local} failed sanity check "
            f"(missing {marker!r}); refusing to keep it"
        )
    digest = hashlib.sha256(data).hexdigest()
    pinned = KNOWN_SHA256.get(local)
    if pinned is None:
        raise RuntimeError(
            f"no pinned SHA-256 for {local}: refusing to "
            "trust an unpinned download (see KNOWN_SHA256; "
            "pass --allow-unpinned only for an explicit "
            "maintainer bootstrap)"
        )
    if digest != pinned.lower():
        raise RuntimeError(
            f"{local} SHA-256 mismatch: download does not "
            "match the pinned upstream hash; refusing it"
        )
    return digest


def _atomic_write(target_dir: Path, local: str, data: bytes):
    """Write data to target_dir/local atomically."""
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{local}.", suffix=".tmp", dir=str(target_dir)
    )
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target_dir / local)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def install(
    force: bool = False, allow_unpinned: bool = False
) -> dict:
    """Download pinned assets; return {name: sha256}.

    Every byte is verified (sanity marker + pinned
    SHA-256) BEFORE the atomic install; failures delete
    the temp download and abort without touching the
    installed file. Refuses unpinned downloads unless
    allow_unpinned is set (explicit bootstrap only).
    """
    target = vendor_dir()
    target.mkdir(parents=True, exist_ok=True)
    checksums: dict[str, str] = {}
    for remote, (local, marker) in XTERM_FILES.items():
        dest = target / local
        if dest.is_file() and not force:
            data = dest.read_bytes()
            if allow_unpinned and local not in KNOWN_SHA256:
                print(
                    f"WARNING: {local} kept without pinned "
                    "hash verification (--allow-unpinned)",
                    file=sys.stderr,
                )
                if not data or marker not in data:
                    raise RuntimeError(
                        f"{local} failed sanity check"
                    )
                digest = hashlib.sha256(data).hexdigest()
            else:
                digest = _verify_bytes(local, data, marker)
            checksums[local] = digest
            print(f"verified {local} ({len(data)} bytes)")
            continue
        # Fail fast BEFORE any network use when the pin is
        # missing and no explicit bootstrap was requested.
        if not allow_unpinned and local not in KNOWN_SHA256:
            raise RuntimeError(
                f"no pinned SHA-256 for {local}: refusing "
                "to download (see KNOWN_SHA256; pass "
                "--allow-unpinned only for an explicit "
                "maintainer bootstrap)"
            )
        url = f"{XTERM_BASE_URL}/{remote}"
        print(f"fetching {url}")
        data = _fetch(url)
        if allow_unpinned and local not in KNOWN_SHA256:
            print(
                f"WARNING: {local} installed WITHOUT "
                "pinned hash verification (--allow-unpinned)",
                file=sys.stderr,
            )
            if not data or marker not in data:
                raise RuntimeError(
                    f"{local} failed sanity check "
                    f"(missing {marker!r}); refusing it"
                )
            digest = hashlib.sha256(data).hexdigest()
        else:
            digest = _verify_bytes(local, data, marker)
        _atomic_write(target, local, data)
        checksums[local] = digest
        print(f"installed {local} ({len(data)} bytes)")
    # Informational only: NEVER a verification source.
    sums = "".join(
        f"{digest}  {name}\n"
        for name, digest in sorted(checksums.items())
    )
    header = (
        f"# Pinned xterm.js {XTERM_VERSION} "
        f"({XTERM_BASE_URL})\n"
        "# Informational only: verified against pinned "
        "hashes in dashboard/install_assets.py, never "
        "against this file.\n"
    )
    _atomic_write(target, "SHA256SUMS", (header + sums).encode())
    return checksums


def check() -> bool:
    """Offline presence/sanity/pinned-hash check."""
    target = vendor_dir()
    ok = True
    warned_unpinned = False
    for _remote, (local, marker) in XTERM_FILES.items():
        dest = target / local
        if not dest.is_file():
            print(f"missing: {dest}")
            ok = False
            continue
        data = dest.read_bytes()
        if not data or marker not in data:
            print(f"corrupt: {dest}")
            ok = False
            continue
        pinned = KNOWN_SHA256.get(local)
        if pinned is None:
            if not warned_unpinned:
                print(
                    "WARNING: no pinned SHA-256 recorded; "
                    "authenticity cannot be verified "
                    "(see KNOWN_SHA256)"
                )
                warned_unpinned = True
            continue
        if hashlib.sha256(data).hexdigest() != pinned.lower():
            print(f"checksum mismatch: {dest}")
            ok = False
    return ok


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Install pinned xterm.js dashboard assets"
    )
    parser.add_argument(
        "--force", action="store_true", help="re-download all"
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="offline check only",
    )
    parser.add_argument(
        "--allow-unpinned",
        action="store_true",
        help=(
            "bootstrap without pinned-hash verification "
            "(explicit maintainer use only; records no "
            "trust)"
        ),
    )
    args = parser.parse_args(argv)
    if args.check:
        return 0 if check() else 1
    try:
        install(
            force=args.force,
            allow_unpinned=args.allow_unpinned,
        )
    except Exception as exc:
        print(f"asset install failed: {exc}", file=sys.stderr)
        return 1
    print(
        "done: xterm.js "
        f"{XTERM_VERSION} installed under {vendor_dir()}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
