# Pi-in-the-Box + OpenShell Architecture

This document captures the system design, trust boundaries, 1st/2nd/3rd-order consequences, and industry gaps behind this repository's **Pi (`@earendil-works/pi-coding-agent`) + OpenShell-style Docker Compose** setup.

---

## 1. Core Thesis

**Pi does not need OpenShell to run, and OpenShell cannot be fully replicated inside Pi.**

They sit at opposite sides of the trust boundary:

- **Pi (`pi.dev`)** is the *agent harness* inside the box: minimalist core (`read`, `write`, `edit`, `bash`), TypeScript extension hooks (`before_agent_start`, `tool_result`), and TUI + JSON/RPC execution modes.
- **OpenShell** is the *out-of-process enforcement plane* outside the box: kernel/container isolation, default-deny egress filtering, and out-of-band credential injection so the agent process never holds raw secrets or makes policy decisions.

Instead of building separate container images per team or network environment, this architecture uses **one shared Pi OCI image** parameterized at launch by:

1. **Monotonic layered policies** (`org-base` + `team` ∩ `network` → frozen `policy.lock.yaml`)
2. **Read-only harness config** (`~/.pi/agent` and `/etc/openshell/capabilities.json` mounted `:ro`)
3. **Out-of-process Gateway proxies** (inference credential injection on `:8080`, L7 egress policy on `:3128`)

---

## 2. Trust Boundaries & Component Map

```mermaid
flowchart LR
  subgraph Box["1. Sandbox Container (pi-box · internal:true network)"]
    RO["~/.pi/agent & /etc/openshell (read-only)"]
    PI["Pi Agent (node) · placeholder key only"]
    BASH["bash / git / curl (unprivileged, cap_drop: ALL)"]
    WORK["/sandbox/work (ephemeral rw worktree)"]
  end

  subgraph GW["2. OpenShell Gateway (out-of-process)"]
    INF["Inference Proxy :8080\nStrips placeholder, injects team secret"]
    EGR["Egress Proxy :3128\nDefault-deny · binary + host + method"]
    AUD["Audit Log :8081\nJSONL decisions"]
  end

  subgraph EXT["3. External / Host Targets"]
    LLM["LLM Backends\ncloud-llm / nim-llm / corp-llm / inference.local"]
    NET["VCS & Registries\ngithub.mock / npmjs / artifactory / evil.mock"]
    HOST["Host Repo / Bot PR\nChecked by exit_quarantine.py"]
  end

  RO -. read-only .-> PI
  PI -->|"HTTP :8080 (NO_PROXY)"| INF --> LLM
  BASH -->|"HTTP_PROXY :3128"| EGR --> NET
  WORK -->|"Diff scan before export"| HOST
```

### Separation of Responsibilities

| Component | Path | Responsibility |
| :--- | :--- | :--- |
| **Policy Layers** | [`policies/`](../policies) | Separate Org invariants (`org-base.yaml`), Team capabilities (`teams/*.yaml`), and Network ceilings (`networks/*.yaml`). |
| **Shared YAML Codec** | [`lib/yaml_codec.py`](../lib/yaml_codec.py) | Single dependency-free YAML parser/serializer shared by compiler and gateway. |
| **Policy Compiler** | [`scripts/compile_policy.py`](../scripts/compile_policy.py) | Monotonically intersects team rules against network ceilings and outputs `build/policy.lock.yaml` + secret-free `build/capabilities.json`. |
| **Pure Policy Evaluator** | [`gateway/policy_eval.py`](../gateway/policy_eval.py) | Side-effect-free `resolve_inference_route()` and `evaluate_egress()` decision functions. |
| **Gateway Server** | [`gateway/server.py`](../gateway/server.py) | HTTP transport layer bridging `sandbox-internal` (`internal: true`) and `egress-net`. |
| **Pi Bridge Extension** | [`openshell-bridge.ts`](../pi-box/pi-config/extensions/openshell-bridge.ts) | Injects read-only `openshell_capabilities` into `systemPromptOptions.sections` and converts proxy/tunnel `403` denials into actionable hints. |
| **Exit Quarantine** | [`scripts/exit_quarantine.py`](../scripts/exit_quarantine.py) | Inspects writable workspace diffs for `.git/hooks/*`, `.github/workflows/*`, `.husky/*`, and `package.json` lifecycle scripts. |

---

## 3. System Design Lens: 1st-, 2nd-, and 3rd-Order Consequences

### Axis 1: Policy Composition & Ownership
- **1st-order:** One shared Pi image serves Team A, Team B, and multiple networks by swapping YAML overlays.
- **2nd-order:** Naive additive merges allow team rules to punch holes in org baselines; dynamic external profile updates cause mid-week policy drift.
- **3rd-order:** Unpredictable blocks push teams to demand a permanent "unrestricted" escape hatch, collapsing governance into theater.
- **Required Invariant:** **Monotonic narrowing + frozen lockfiles**—overlays can only restrict or select approved capability packs, compiled into a content-hashed `policy.lock.yaml` per launch.

### Axis 2: Network Egress & Inference Routing
- **1st-order:** Raw API keys never enter `pi-box`; prompt injections running `curl`/`bash` cannot exfiltrate `.env` or reach arbitrary external hosts.
- **2nd-order:** Strict allowlists break transitive CDN/package fetches; injected prompts try covert exfiltration via permitted pipes (git commits/PRs); local air-gapped models behave differently than cloud frontier models.
- **3rd-order:** Without internal package mirrors and tier-tuned Pi profiles, engineers bypass the sandbox on host laptops.
- **Required Invariant:** Binary-scoped egress + inside-boundary mirrors (`artifactory.corp.mock`) + network-tier-paired inference/prompts.

### Axis 3: Filesystem & Exit Boundary
- **1st-order:** Read-only `~/.pi/agent` prevents the agent from rewriting its own `AGENTS.md`, extensions, or skills; `/sandbox/work` isolates writes.
- **2nd-order:** Direct RW bind-mounts to a human's checkout allow compromised agents to write `.git/hooks/`, `.github/workflows/`, or `package.json` `postinstall` scripts that execute on the host later.
- **3rd-order:** Mature setups decouple the box into ephemeral worktrees + warm dependency layers + automated exit diff quarantine.
- **Required Invariant:** Never treat writable sandbox output as trusted; scan diffs for implicit host-execution vectors before host merge or PR creation.

### Axis 4: Agent Awareness vs. Blind Enforcement
- **1st-order:** Keeping Pi completely ignorant of OpenShell allows zero-modification drop-in.
- **2nd-order:** Blind agents burn tokens in 10–20 turn retry loops on opaque `EPERM` / `403` / `undici` tunnel errors (e.g., Node `undici` discards `403` proxy bodies during `HTTP CONNECT`).
- **3rd-order:** **Split-plane design**—enforcement stays strictly out-of-process in the Gateway, while Pi receives a read-only capability manifest and structured denial banners.

### Axis 5: Identity, Attribution & Scale
- **1st-order:** A single launcher compiles a profile and spins up an isolated sandbox.
- **2nd-order:** Sharing a static team credential hides which user/task triggered spend or bad pushes; high-churn single-identity runs can hit gateway mutation ceilings.
- **3rd-order:** Converge on per-task attribution (`user + team + policy_hash`) and dual-mode parity (interactive TUI + headless JSON/RPC over the same box spec).

---

## 4. Ecosystem Gaps Addressed by This Prototype

1. **Layered Policy Lockfiles:** Monotonic `org -> team -> network` compilation with deterministic `sha256` pinning.
2. **Structured Block Feedback in Pi:** Enriching both raw HTTP `403` JSON payloads and stripped `undici` `CONNECT` tunnel rejections via `openshell-bridge.ts`.
3. **Exit-Boundary Quarantine:** Catching `.git/hooks/pre-commit`, CI workflow edits, and `postinstall` scripts before changes leave the box.
4. **Network-Adaptive Inference Routing:** Switching seamlessly between `cloud-llm.mock`, `nim-llm.mock`, `corp-llm.mock`, and zero-secret `inference.local` without modifying the `pi-box` image.
