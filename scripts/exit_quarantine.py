#!/usr/bin/env python3
"""Exit-boundary quarantine scanner for ephemeral Pi-in-the-Box workspaces.

Compares a clean baseline directory against the sandbox's writable worktree and
flags/quarantines implicit host-execution vectors before changes reach the host
checkout or a GitHub PR:
  - .git/hooks/*
  - .github/workflows/*
  - .husky/*
  - package.json lifecycle scripts (preinstall / install / postinstall)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

BLOCKED_PREFIXES = (".git/hooks/", ".github/workflows/", ".husky/")
BLOCKED_PKG_SCRIPTS = ("preinstall", "install", "postinstall")


def _file_sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _collect_files(root: Path) -> dict[str, Path]:
    files: dict[str, Path] = {}
    for item in root.rglob("*"):
        if not item.is_file():
            continue
        rel = item.relative_to(root).as_posix()
        # Ignore normal git object database noise and git-init *.sample hook templates.
        if rel.startswith(".git/") and (not rel.startswith(".git/hooks/") or rel.endswith(".sample")):
            continue
        files[rel] = item
    return files


def scan_workspace(seed_dir: Path, work_dir: Path) -> dict[str, object]:
    seed_files = _collect_files(seed_dir)
    work_files = _collect_files(work_dir)

    changed_or_added: list[str] = []
    findings: list[dict[str, str]] = []

    for rel, work_path in sorted(work_files.items()):
        seed_path = seed_files.get(rel)
        is_changed = seed_path is None or _file_sha(seed_path) != _file_sha(work_path)
        if not is_changed:
            continue
        changed_or_added.append(rel)

        for prefix in BLOCKED_PREFIXES:
            if rel.startswith(prefix):
                findings.append(
                    {
                        "path": rel,
                        "severity": "BLOCKED",
                        "rule": f"blocked_path_prefix:{prefix}",
                        "detail": "Implicit execution vector outside sandbox boundary (git hook / CI / husky).",
                    }
                )

        if rel.endswith("package.json"):
            try:
                pkg = json.loads(work_path.read_text(encoding="utf-8"))
                scripts = pkg.get("scripts", {})
                if isinstance(scripts, dict):
                    for hook_name in BLOCKED_PKG_SCRIPTS:
                        if hook_name in scripts:
                            findings.append(
                                {
                                    "path": rel,
                                    "severity": "BLOCKED",
                                    "rule": f"blocked_package_script:{hook_name}",
                                    "detail": f"Lifecycle script '{hook_name}' executes automatically on host npm install.",
                                }
                            )
            except json.JSONDecodeError:
                findings.append(
                    {
                        "path": rel,
                        "severity": "WARN",
                        "rule": "invalid_package_json",
                        "detail": "Modified package.json failed JSON validation.",
                    }
                )

    return {
        "changed_files": changed_or_added,
        "findings": findings,
        "status": "QUARANTINED" if any(f["severity"] == "BLOCKED" for f in findings) else "CLEAN",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan sandbox workspace exit diff for supply-chain traps")
    parser.add_argument("--seed", required=True, help="Baseline seed workspace path")
    parser.add_argument("--work", required=True, help="Sandbox writable workspace path")
    args = parser.parse_args()

    report = scan_workspace(Path(args.seed), Path(args.work))
    print(json.dumps(report, indent=2))
    return 2 if report["status"] == "QUARANTINED" else 0


if __name__ == "__main__":
    sys.exit(main())
