#!/usr/bin/env python3
"""Generate THIRD_PARTY_LICENSES.txt from Cargo metadata."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "THIRD_PARTY_LICENSES.txt"


def main() -> int:
    proc = subprocess.run(
        ["cargo", "metadata", "--format-version", "1"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        return proc.returncode

    meta = json.loads(proc.stdout)
    workspace_ids = set(meta.get("workspace_members", []))
    packages = []
    seen = set()

    for pkg in meta.get("packages", []):
        if pkg["id"] in workspace_ids:
            continue
        key = (pkg["name"], pkg["version"])
        if key in seen:
            continue
        seen.add(key)
        lic = pkg.get("license")
        if not lic and pkg.get("license_file"):
            lic_path = pathlib.Path(pkg["manifest_path"]).parent / pkg["license_file"]
            first_line = ""
            if lic_path.exists():
                for line in lic_path.read_text(errors="ignore").splitlines():
                    if line.strip():
                        first_line = line.strip()
                        break
            lic = f"See {pkg['license_file']} ({first_line})" if first_line else f"See {pkg['license_file']}"
        repo = pkg.get("repository") or pkg.get("homepage") or ""
        packages.append((pkg["name"], pkg["version"], lic or "Unknown", repo))

    packages.sort(key=lambda x: (x[0].lower(), x[1]))

    lines = [
        "THIRD-PARTY SOFTWARE NOTICES AND LICENSES",
        "=========================================",
        "",
        "veil-core is licensed under GNU General Public License v3.0 or later (GPL-3.0-or-later).",
        "See LICENSE for the full license text and TRADEMARKS.md for trademark notices.",
        "Corresponding Source: https://github.com/The-Veil-Foundation/veil-core",
        "",
        "Upstream Base",
        "-------------",
        "- ryNet (core/) — Copyright (C) yzewe and contributors",
        "  License: GPL-3.0-or-later",
        "  Source:  https://github.com/yzewe/ryNet",
        "",
        "Vendored & Patched Crates (see vendor/README.md for patch details)",
        "------------------------------------------------------------------",
        "- quinn-proto 0.11.18 (Apache-2.0 OR MIT)",
        "- h2 0.4.20 (MIT)",
        "- rustls 0.23.45 (Apache-2.0 OR ISC OR MIT)",
        "- tokio 1.53.1 (MIT)",
        "",
        "Special-License Crates",
        "----------------------",
        "- yggdrasil-proto — LGPL-3.0 with Static/Dynamic Linking Exception",
        "  (see upstream LICENSE in crate archive)",
        "- petrified — MPL-2.0",
        "",
        f"Rust Crate Dependencies ({len(packages)} packages)",
        "--------------------------------------------------",
    ]

    for name, version, lic, repo in packages:
        entry = f"- {name} {version} — {lic}"
        if repo:
            entry += f" ({repo})"
        lines.append(entry)

    lines.append("")
    OUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {OUT} ({len(packages)} crates)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
