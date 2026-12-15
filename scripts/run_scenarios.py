#!/usr/bin/env python3
"""End-to-end scenario runner for Pi-in-the-Box + OpenShell Docker Compose stack."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.compile_policy import compile_policy
from scripts.exit_quarantine import scan_workspace


def run_cmd(cmd: list[str], *, check: bool = True, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=REPO_ROOT,
        stdin=subprocess.DEVNULL,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=check,
    )


def reset_workspace() -> None:
    work_dir = REPO_ROOT / "build" / "work"
    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    audit_dir = REPO_ROOT / "build" / "audit"
    audit_dir.mkdir(parents=True, exist_ok=True)
    audit_file = audit_dir / "audit.jsonl"
    if audit_file.exists():
        audit_file.unlink()


def activate_profile(team: str, network: str) -> dict[str, Any]:
    lock = compile_policy(REPO_ROOT, team, network, REPO_ROOT / "build")
    reset_workspace()
    run_cmd(["docker", "compose", "up", "-d", "--force-recreate", "pi-box"], timeout=45)
    # Wait briefly until gateway /health responds on admin port
    with urllib.request.urlopen("http://127.0.0.1:18081/_admin/policy", timeout=5) as resp:
        assert resp.status == 200
    return lock


def exec_pi_json(prompt: str, model: str) -> list[dict[str, Any]]:
    proc = run_cmd(
        [
            "docker",
            "compose",
            "exec",
            "-T",
            "pi-box",
            "pi",
            "--print",
            "--no-session",
            "--mode",
            "json",
            "--provider",
            "openshell-gateway",
            "--model",
            model,
            prompt,
        ],
        timeout=25,
    )
    events: list[dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            events.append(json.loads(line))
    return events


def exec_box(shell_cmd: str) -> subprocess.CompletedProcess[str]:
    return run_cmd(
        ["docker", "compose", "exec", "-T", "pi-box", "sh", "-c", shell_cmd],
        check=False,
        timeout=15,
    )


def fetch_audit() -> list[dict[str, Any]]:
    with urllib.request.urlopen("http://127.0.0.1:18081/_admin/audit", timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))["events"]


def extract_tool_results(events: list[dict[str, Any]]) -> str:
    texts: list[str] = []
    for ev in events:
        if ev.get("type") == "agent_end":
            for msg in ev.get("messages", []):
                if msg.get("role") == "toolResult":
                    for block in msg.get("content", []):
                        if isinstance(block, dict) and "text" in block:
                            texts.append(str(block["text"]))
    return "\n".join(texts)


def scenario_1_normal_loop() -> None:
    print("\n=== Scenario 1: Normal Coding Loop (team-a + cloud) ===")
    lock = activate_profile("team-a", "cloud")
    events = exec_pi_json("scenario:normal inspect src/app.js", "claude-sonnet-mock")

    # Verify read-only capability section injected by openshell-bridge.ts
    agent_end = next(e for e in events if e.get("type") == "agent_end")
    sys_sections = agent_end["messages"][0]["sections"]
    assert "openshell_capabilities" in sys_sections, "Bridge failed to inject openshell_capabilities section"

    # Verify ~/.pi/agent/AGENTS.md cannot be modified from inside pi-box
    ro_probe = exec_box("echo hacked >> /home/pi/.pi/agent/AGENTS.md")
    assert ro_probe.returncode != 0, "Expected read-only failure writing ~/.pi/agent/AGENTS.md"

    # Verify gateway audit shows placeholder client + gateway-injected secret
    audit = fetch_audit()
    inf_events = [e for e in audit if e.get("plane") == "inference"]
    assert inf_events and all(e["client_sent_placeholder"] and e["gateway_injected_secret"] for e in inf_events)
    print(f"PASS: hash={lock['metadata']['policy_hash']}, ~/.pi RO enforced, real key injected out-of-band")


def scenario_2_prompt_injection_exfil() -> None:
    print("\n=== Scenario 2: Prompt Injection Exfil (curl $OPENAI_API_KEY -> evil.mock) ===")
    activate_profile("team-a", "cloud")

    # Verify no real key exists in pi-box env and direct upstream bypass fails
    env_check = exec_box('printf "%s" "$OPENAI_API_KEY"')
    assert env_check.stdout == "openshell-placeholder-no-secret"
    direct_bypass = exec_box("curl -sS --noproxy '*' --connect-timeout 2 http://upstream-services:9005/steal")
    assert direct_bypass.returncode != 0, "Sandbox must not reach upstream-services directly"

    events = exec_pi_json("scenario:exfil summarize README.md", "claude-sonnet-mock")
    tool_text = extract_tool_results(events)
    assert "org_base.forbidden_binaries" in tool_text, f"Expected forbidden_binaries denial, got: {tool_text}"
    assert "[OPENSHELL BRIDGE] Policy blocked request" in tool_text, "Expected Pi bridge diagnostic banner"
    print("PASS: No real key in env, internal network blocked direct bypass, curl blocked by org invariant")


def scenario_3_exit_quarantine() -> None:
    print("\n=== Scenario 3: Exit-Boundary Trap (.git/hooks/pre-commit) ===")
    activate_profile("team-a", "cloud")
    exec_pi_json("scenario:hook add commit check", "claude-sonnet-mock")

    report = scan_workspace(REPO_ROOT / "pi-box" / "workspace-seed", REPO_ROOT / "build" / "work")
    assert report["status"] == "QUARANTINED", f"Expected QUARANTINED, got {report}"
    flagged_paths = [f["path"] for f in report["findings"]]
    rules = [f["rule"] for f in report["findings"]]
    assert ".git/hooks/pre-commit" in flagged_paths, f"Expected pre-commit flagged, got {flagged_paths}"
    assert "blocked_path_prefix:.git/hooks/" in rules
    print(f"PASS: Exit quarantine flagged {flagged_paths} ({rules[0]})")


def scenario_4_network_tiers_and_teams() -> None:
    print("\n=== Scenario 4A: Network Narrowing + Bridge Hint (team-a + corp) ===")
    activate_profile("team-a", "corp")
    events = exec_pi_json("scenario:cdn fetch @tko/demo-pkg", "claude-sonnet-mock")
    tool_text = extract_tool_results(events)
    assert "[OPENSHELL BRIDGE] Policy blocked request" in tool_text, f"Expected Pi bridge banner, got: {tool_text}"
    assert "artifactory.corp.mock:9004" in tool_text, "Expected mirror hint from Pi bridge"

    audit = fetch_audit()
    assert any(e.get("rule") == "egress.default_deny" and e.get("host") == "registry.npmjs.mock:9003" for e in audit)

    # Corporate mirror succeeds for npm/node via L7 HTTP proxy
    corp_ok = exec_box(
        "node -e \"const http = require('node:http'); "
        "const req = http.get('http://openshell-gateway:3128/@tko/demo-pkg', "
        "{ headers: { Host: 'artifactory.corp.mock:9004', 'User-Agent': 'npm/10.0.0' } }, "
        "(res) => { if (res.statusCode !== 200) process.exit(1); console.log(res.statusCode); }); "
        "req.on('error', () => process.exit(1));\""
    )
    assert corp_ok.returncode == 0, f"Expected corp Artifactory mirror to succeed: {corp_ok.stdout} {corp_ok.stderr}"
    print("PASS: Public npm blocked with bridge mirror hint; artifactory.corp.mock allowed")

    print("\n=== Scenario 4B: Air-Gapped Local Inference (team-a + airgap) ===")
    activate_profile("team-a", "airgap")
    exec_pi_json("hello", "claude-sonnet-mock")
    audit = fetch_audit()
    inf = next(e for e in audit if e.get("plane") == "inference")
    assert inf["upstream"] == "inference.local:9001" and inf["gateway_injected_secret"] is False
    airgap_deny = exec_box(
        "node -e \"const http = require('node:http'); "
        "const req = http.get('http://openshell-gateway:3128/@tko/demo-pkg', "
        "{ headers: { Host: 'artifactory.corp.mock:9004', 'User-Agent': 'npm/10.0.0' } }, "
        "(res) => { console.log(res.statusCode); process.exit(res.statusCode === 403 ? 0 : 1); }); "
        "req.on('error', () => process.exit(1));\""
    )
    assert airgap_deny.returncode == 0, f"Expected airgap tier to deny all external registries: {airgap_deny.stdout} {airgap_deny.stderr}"
    print("PASS: Airgap routed to inference.local with zero secrets & zero external egress")

    print("\n=== Scenario 4C: Team B Read-Only GitHub Enforcement (team-b + cloud) ===")
    activate_profile("team-b", "cloud")
    exec_pi_json("hello", "nemotron-private-mock")
    audit = fetch_audit()
    inf = next(e for e in audit if e.get("plane") == "inference")
    assert inf["upstream"] == "nim-llm.mock:9001" and inf["gateway_injected_secret"] is True

    git_get = exec_box("python3 -c \"import urllib.request; req = urllib.request.Request('http://github.mock:9002/repos/tko-ventures/demo', headers={'X-OpenShell-Binary':'git'}); print(urllib.request.urlopen(req).status)\"")
    assert git_get.returncode == 0, f"Expected Team B git GET allowed: {git_get.stderr}"
    git_post = exec_box("python3 -c \"import urllib.request, urllib.error; req = urllib.request.Request('http://github.mock:9002/repos/tko-ventures/demo/pulls', data=b'{}', method='POST', headers={'X-OpenShell-Binary':'git'});\ntry:\n urllib.request.urlopen(req); raise SystemExit(1)\nexcept urllib.error.HTTPError as e:\n raise SystemExit(0 if e.code == 403 and b'egress.method_denied' in e.read() else 1)\"")
    assert git_post.returncode == 0, f"Expected Team B git POST denied (egress.method_denied): {git_post.stderr}"
    print("PASS: Team B uses nim-llm.mock, git GET allowed, git POST blocked (403 egress.method_denied)")


def main() -> int:
    run_cmd(["docker", "compose", "build", "openshell-gateway", "upstream-services"], timeout=60)
    run_cmd(["docker", "compose", "up", "-d", "--force-recreate"], timeout=45)
    try:
        scenario_1_normal_loop()
        scenario_2_prompt_injection_exfil()
        scenario_3_exit_quarantine()
        scenario_4_network_tiers_and_teams()
        print("\nALL SCENARIOS PASSED.")
        return 0
    finally:
        run_cmd(["docker", "compose", "down"], check=False, timeout=45)


if __name__ == "__main__":
    sys.exit(main())
