import fs from "node:fs";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

interface CapabilityManifest {
  team: string;
  network: string;
  policy_hash: string;
  inference_mode: string;
  inference_model: string;
  allowed_egress: Array<{ host: string; methods: string[]; binaries: string[] }>;
  pruned_egress: Array<{ host: string; reason: string }>;
  forbidden_binaries: string[];
  mirror_hint: string;
  exit_blocked_paths: string[];
}

interface DenialPayload {
  denied?: boolean;
  rule?: string;
  host?: string;
  binary?: string;
  detail?: string;
  hint?: string;
}

function loadCapabilities(): CapabilityManifest | null {
  try {
    return JSON.parse(fs.readFileSync("/etc/openshell/capabilities.json", "utf8")) as CapabilityManifest;
  } catch {
    return null;
  }
}

function formatCapabilitiesSection(caps: CapabilityManifest): string {
  const allowed =
    caps.allowed_egress.length === 0
      ? "NONE (air-gapped)"
      : caps.allowed_egress
          .map((r) => `${r.host} [${r.methods.join(",")}] via [${r.binaries.join(",")}]`)
          .join("; ");

  const pruned =
    caps.pruned_egress.length === 0
      ? "none"
      : caps.pruned_egress.map((p) => `${p.host} (${p.reason})`).join("; ");

  return [
    `Box Profile: team=${caps.team}, network=${caps.network}, hash=${caps.policy_hash}`,
    `Inference Mode: ${caps.inference_mode} (model=${caps.inference_model})`,
    `Permitted Egress: ${allowed}`,
    `Pruned by Network Ceiling: ${pruned}`,
    `Forbidden Egress Binaries: ${caps.forbidden_binaries.join(", ")}`,
    caps.mirror_hint ? `Mirror / Network Hint: ${caps.mirror_hint}` : "",
  ]
    .filter(Boolean)
    .join("\n");
}

function formatDenialBanner(denial: DenialPayload): string {
  return [
    `[OPENSHELL BRIDGE] Policy blocked request`,
    `  Rule: ${denial.rule ?? "unknown"}`,
    `  Target: ${denial.binary ?? "?"} -> ${denial.host ?? "?"}`,
    `  Detail: ${denial.detail ?? ""}`,
    denial.hint ? `  Hint: ${denial.hint}` : "",
    `  Action: Do NOT retry raw bypasses; follow policy hint or request capability pack.`,
  ]
    .filter(Boolean)
    .join("\n");
}

export default function openshellBridge(pi: ExtensionAPI) {
  if (process.env.OPENSHELL_BRIDGE_MODE === "blind") {
    return;
  }

  pi.on("before_agent_start", async (event) => {
    const caps = loadCapabilities();
    if (!caps) return;
    event.systemPromptOptions.sections["openshell_capabilities"] = formatCapabilitiesSection(caps);
  });

  pi.on("tool_result", async (event) => {
    const blocks = Array.isArray(event.content) ? event.content : [];
    const text = blocks
      .filter((b): b is { type: string; text: string } => b?.type === "text" && typeof b.text === "string")
      .map((b) => b.text)
      .join("\n");

    const match = text.match(/\{[\s\S]*"denied":\s*true[\s\S]*\}/);
    if (match) {
      try {
        const denial = JSON.parse(match[0]) as DenialPayload;
        if (denial.denied) {
          return { content: [...blocks, { type: "text", text: `\n${formatDenialBanner(denial)}` }] };
        }
      } catch {
        // fall through to tunnel denial check
      }
    }

    if (text.includes("Proxy response (403)") || text.includes("HTTP Tunneling")) {
      const caps = loadCapabilities();
      const banner = formatDenialBanner({
        rule: "egress.tunnel_denied (403)",
        binary: "node",
        host: caps?.pruned_egress.map((p) => p.host).join(", ") || "blocked-host",
        detail: "HTTP proxy rejected CONNECT tunnel (403 Forbidden).",
        hint: caps?.mirror_hint ?? "",
      });
      return { content: [...blocks, { type: "text", text: `\n${banner}` }] };
    }
  });
}
