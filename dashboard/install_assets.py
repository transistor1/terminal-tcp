"""Install pinned xterm.js assets for local serving.

The dashboard never uses a CDN at runtime: these files are
downloaded once (pinned version below), verified, and served
from `static/vendor/xterm/` by the dashboard server.

Usage (repository root, needs network ONCE)::

    python3 -m dashboard.install_assets
    python3 -m dashboard.install_assets --force
    python3 -m dashboard.install_assets --check

`--check` is offline: it only verifies presence/sanity of
already-installed files and exits nonzero when missing.

xterm.js is MIT-licensed; the installer also fetches the
upstream LICENSE file, and `static/vendor/ATTRIBUTION.md`
records version, source URLs, and license.
"""

import argparse
import hashlib
import sys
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
        if response.status != 200:
            raise RuntimeError(
                f"unexpected HTTP {response.status} for {url}"
            )
        return response.read()


def install(force: bool = False) -> dict:
    """Download pinned assets; return {name: sha256}."""
    target = vendor_dir()
    target.mkdir(parents=True, exist_ok=True)
    checksums: dict[str, str] = {}
    for remote, (local, marker) in XTERM_FILES.items():
        dest = target / local
        if dest.is_file() and not force:
            data = dest.read_bytes()
        else:
            url = f"{XTERM_BASE_URL}/{remote}"
            print(f"fetching {url}")
            data = _fetch(url)
            dest.write_bytes(data)
        if not data or marker not in data:
            raise RuntimeError(
                f"{local} failed sanity check "
                f"(missing {marker!r}); refusing to keep it"
            )
        digest = hashlib.sha256(data).hexdigest()
        checksums[local] = digest
        print(f"installed {local} ({len(data)} bytes)")
    sums = "".join(
        f"{digest}  {name}\n"
        for name, digest in sorted(checksums.items())
    )
    (target / "SHA256SUMS").write_text(sums, encoding="utf-8")
    header = (
        f"# Pinned xterm.js {XTERM_VERSION} "
        f"({XTERM_BASE_URL})\n"
    )
    with (target / "SHA256SUMS").open("r+") as handle:
        body = handle.read()
        handle.seek(0)
        handle.write(header + body)
    return checksums


def check() -> bool:
    """Offline presence/sanity check; True when complete."""
    target = vendor_dir()
    ok = True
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
    args = parser.parse_args(argv)
    if args.check:
        return 0 if check() else 1
    try:
        install(force=args.force)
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
