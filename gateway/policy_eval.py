"""Pure, side-effect-free policy evaluation functions for OpenShell Gateway."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class EgressDecision:
    allowed: bool
    rule: str
    detail: str
    hint: str = ""


@dataclass(frozen=True)
class InferenceRoute:
    upstream_host: str
    injected_secret: str | None


def resolve_inference_route(policy: dict[str, Any], secret_store: dict[str, str]) -> InferenceRoute:
    """Resolve upstream inference host and out-of-band credential from locked policy."""
    inf = policy["inference"]
    mode = str(policy["metadata"]["inference_mode"])
    upstream_host = str(inf["upstream_host"])
    provider_name = str(inf["provider_name"])

    if mode == "local":
        return InferenceRoute(upstream_host=upstream_host, injected_secret=None)
    if mode == "corp_gateway":
        return InferenceRoute(upstream_host=upstream_host, injected_secret=secret_store["corp-gateway"])
    return InferenceRoute(upstream_host=upstream_host, injected_secret=secret_store.get(provider_name))


def evaluate_egress(policy: dict[str, Any], *, binary: str, method: str, host: str) -> EgressDecision:
    """Evaluate an outbound HTTP/CONNECT request against org invariants and narrowed team/network rules."""
    egress = policy["egress_policy"]
    meta = policy["metadata"]
    hint = str(egress.get("mirror_hint", ""))

    forbidden_bins = set(egress.get("forbidden_binaries", []))
    if binary in forbidden_bins:
        return EgressDecision(
            allowed=False,
            rule="org_base.forbidden_binaries",
            detail=f"Binary '{binary}' is unconditionally banned from outbound egress by org-base invariant.",
            hint=hint,
        )

    matched = next((r for r in egress.get("allowed_rules", []) if str(r["host"]) == host), None)
    if matched is None:
        return EgressDecision(
            allowed=False,
            rule="egress.default_deny",
            detail=f"Host '{host}' is not permitted in policy ({meta['team']} + {meta['network']}).",
            hint=hint,
        )

    allowed_bins = set(matched.get("binaries", []))
    if binary not in allowed_bins:
        return EgressDecision(
            allowed=False,
            rule="egress.binary_not_permitted",
            detail=f"Binary '{binary}' is not allowlisted for '{host}'. Permitted: {sorted(allowed_bins)}.",
            hint=hint,
        )

    if method == "CONNECT":
        return EgressDecision(allowed=True, rule="egress.allow_tunnel", detail="CONNECT tunnel permitted for allowlisted host/binary.")

    allowed_methods = set(matched.get("methods", []))
    if method not in allowed_methods:
        return EgressDecision(
            allowed=False,
            rule="egress.method_denied",
            detail=f"HTTP {method} on '{host}' denied. Allowed methods: {sorted(allowed_methods)}.",
            hint=hint,
        )

    return EgressDecision(allowed=True, rule="egress.allow", detail="Permitted by compiled policy.")
