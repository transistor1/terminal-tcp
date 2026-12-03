# Pinned xterm.js vendor assets (served locally, no CDN)

The dashboard serves these files from
`static/vendor/xterm/`:

- `xterm.js`
- `xterm.css`
- `LICENSE` (upstream license text)
- `SHA256SUMS` (written by the installer)

They are intentionally NOT committed (build artifact from a
pinned release). Install once from the repository root
(requires network ONCE):

```sh
python3 -m dashboard.install_assets
```

Offline check:

```sh
python3 -m dashboard.install_assets --check
```

Without these files the dashboard root (`/`) returns HTTP
503 with install instructions, while the JSON API
(`/api/...`) keeps working. See
[ATTRIBUTION.md](ATTRIBUTION.md) for version, source URLs,
and license.

Integrity: the installer verifies every download against
pinned SHA-256 hashes (`KNOWN_SHA256` in
`dashboard/install_assets.py`) before installing it
atomically; `SHA256SUMS` here is informational only and is
never trusted as a verification source.
