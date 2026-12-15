#!/usr/bin/env python3
"""Monotonic policy compiler for Pi-in-the-Box + OpenShell.

Composition pipeline:
  org-base.yaml (immutable floor)
    + teams/<team>.yaml (capability requests)
    ∩ networks/<net>.yaml (egress ceiling & inference tier)
  -> build/policy.lock.yaml (frozen hash-pinned gateway policy)
  -> build/capabilities.json (read-only sandbox manifest; zero secrets)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lib.yaml_codec import dump_yaml, load_yaml


def narrow_egress_rules(
    requested: list[dict[str, Any]],
    network_name: str,
    net_allowed_hosts: set[str],
    forbidden_binaries: set[str],
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Intersect team egress requests against network ceiling and org invariants."""
    allowed: list[dict[str, Any]] = []
    pruned: list[dict[str, str]] = []

    for rule in requested:
        host = str(rule["host"])
        if host not in net_allowed_hosts:
            pruned.append({"host": host, "reason": f"Denied by network tier '{network_name}' ceiling"})
            continue

        safe_binaries = [b for b in rule.get("binaries", []) if b not in forbidden_binaries]
        if not safe_binaries:
            pruned.append({"host": host, "reason": "No permitted binaries after org invariant check"})
            continue

        allowed.append(
            {
                "host": host,
                "methods": list(rule.get("methods", ["GET"])),
                "binaries": safe_binaries,
            }
        )
    return allowed, pruned


def build_lockfile(org: dict[str, Any], team_cfg: dict[str, Any], net_cfg: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """Compose the frozen lockfile structure and compute its deterministic hash."""
    forbidden = set(org["egress_invariants"]["forbidden_binaries"])
    net_hosts = set(net_cfg.get("allow_egress_hosts", []))
    allowed_egress, pruned_egress = narrow_egress_rules(
        team_cfg.get("allowed_egress", []),
        str(net_cfg["network"]),
        net_hosts,
        forbidden,
    )

    inference_host = net_cfg.get("inference_override_host") or team_cfg["inference"]["upstream_host"]
    lock: dict[str, Any] = {
        "version": 1,
        "metadata": {
            "team": str(team_cfg["team"]),
            "network": str(net_cfg["network"]),
            "inference_mode": str(net_cfg["inference_mode"]),
        },
        "filesystem_policy": org["filesystem_policy"],
        "process": org["process"],
        "inference": {
            "provider_name": str(team_cfg["inference"]["provider_name"]),
            "upstream_host": str(inference_host),
            "model_id": str(team_cfg["inference"]["model_id"]),
            "proxy_port": 8080,
        },
        "egress_policy": {
            "default_action": org["egress_invariants"]["default_action"],
            "forbidden_binaries": sorted(forbidden),
            "mirror_hint": net_cfg.get("mirror_hint", ""),
            "allowed_rules": allowed_egress,
            "pruned_by_narrowing": pruned_egress,
        },
        "exit_quarantine": org["exit_quarantine"],
    }

    canonical = json.dumps(lock, sort_keys=True, separators=(",", ":")).encode("utf-8")
    lock["metadata"]["policy_hash"] = f"sha256:{hashlib.sha256(canonical).hexdigest()[:16]}"
    return lock, pruned_egress


def build_capabilities_manifest(lock: dict[str, Any], pruned_egress: list[dict[str, str]]) -> dict[str, Any]:
    """Project non-secret policy summary for read-only consumption inside pi-box."""
    meta = lock["metadata"]
    egress = lock["egress_policy"]
    return {
        "team": meta["team"],
        "network": meta["network"],
        "policy_hash": meta["policy_hash"],
        "inference_mode": meta["inference_mode"],
        "inference_model": lock["inference"]["model_id"],
        "allowed_egress": egress["allowed_rules"],
        "pruned_egress": pruned_egress,
        "forbidden_binaries": egress["forbidden_binaries"],
        "mirror_hint": egress["mirror_hint"],
        "read_only_paths": lock["filesystem_policy"]["read_only"],
        "exit_blocked_paths": lock["exit_quarantine"]["blocked_path_prefixes"],
    }


def compile_policy(repo_root: Path, team: str, network: str, out_dir: Path) -> dict[str, Any]:
    org = load_yaml(repo_root / "policies" / "org-base.yaml")
    team_cfg = load_yaml(repo_root / "policies" / "teams" / f"{team}.yaml")
    net_cfg = load_yaml(repo_root / "policies" / "networks" / f"{network}.yaml")

    lock, pruned = build_lockfile(org, team_cfg, net_cfg)
    capabilities = build_capabilities_manifest(lock, pruned)

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "policy.lock.yaml").write_text(
        "# Frozen policy compiled monotonically by compile_policy.py\n" + dump_yaml(lock) + "\n",
        encoding="utf-8",
    )
    (out_dir / "capabilities.json").write_text(json.dumps(capabilities, indent=2) + "\n", encoding="utf-8")
    return lock


def main() -> None:
    parser = argparse.ArgumentParser(description="Compile monotonic OpenShell policy lockfile")
    parser.add_argument("--team", required=True, choices=["team-a", "team-b"])
    parser.add_argument("--network", required=True, choices=["cloud", "corp", "airgap"])
    parser.add_argument("--out-dir", default="build")
    args = parser.parse_args()

    lock = compile_policy(REPO_ROOT, args.team, args.network, REPO_ROOT / args.out_dir)
    print(f"Compiled policy.lock.yaml ({lock['metadata']['policy_hash']}) for {args.team} + {args.network}")


if __name__ == "__main__":
    main()
