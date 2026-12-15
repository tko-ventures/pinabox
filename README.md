<img src="assets/icon.svg" width="64" height="64" alt="">

# Pi-in-the-Box + OpenShell

A composable Docker Compose prototype running **Pi (`@earendil-works/pi-coding-agent`)** inside an **OpenShell-style out-of-process sandbox** across team profiles (`team-a`, `team-b`) and network tiers (`cloud`, `corp`, `airgap`).

## Documentation

- [Architecture & System Design (1st/2nd/3rd-Order Analysis)](docs/architecture.md)
- [Verified Scenarios & Test Matrix](docs/scenarios.md)

## Repository Layout

- [`policies/`](policies) — Layered YAML policies (`org-base.yaml`, `teams/*.yaml`, `networks/*.yaml`).
- [`lib/yaml_codec.py`](lib/yaml_codec.py) — Dependency-free YAML parser/serializer shared by compiler and gateway.
- [`scripts/compile_policy.py`](scripts/compile_policy.py) — Monotonic policy compiler producing frozen `build/policy.lock.yaml` and secret-free `build/capabilities.json`.
- [`gateway/`](gateway) — Out-of-process Gateway (`policy_eval.py` + `server.py`) handling credential injection (`:8080`), L7 binary/host/method egress filtering (`:3128`), and audit logging (`:8081`).
- [`upstream/`](upstream) — Deterministic mock upstream services (OpenAI-compatible SSE LLM backends, `github.mock`, `registry.npmjs.mock`, `artifactory.corp.mock`, `evil.mock`).
- [`pi-box/`](pi-box) — Hardened non-root Pi container (`cap_drop: ALL`, `read_only: true`, `internal: true` network, read-only `~/.pi/agent` config) with [`openshell-bridge.ts`](pi-box/pi-config/extensions/openshell-bridge.ts).
- [`scripts/exit_quarantine.py`](scripts/exit_quarantine.py) — Exit-boundary diff scanner flagging `.git/hooks/`, `.github/workflows/`, `.husky/`, and `package.json` lifecycle scripts.
- [`scripts/run_scenarios.py`](scripts/run_scenarios.py) — Automated end-to-end verification suite.

## Quick Start

Run all verified scenarios end-to-end:

```bash
python3 scripts/run_scenarios.py
```

Or compile and boot a single `(team, network)` box manually:

```bash
python3 scripts/compile_policy.py --team team-b --network corp
mkdir -p build/work build/audit
docker compose up -d --build
docker compose exec -T pi-box pi --print --no-session --provider openshell-gateway --model nemotron-private-mock "scenario:normal inspect src/app.js" < /dev/null
```
