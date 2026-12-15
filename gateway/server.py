#!/usr/bin/env python3
"""OpenShell-style Gateway HTTP server (thin transport layer over policy_eval).

Ports:
  - 8080: Inference & Privacy Router (/v1/chat/completions only; out-of-band secrets)
  - 3128: Forward L7 Egress Policy Proxy (evaluates binary + host + method)
  - 8081: Control-plane audit & policy inspection endpoint
"""

from __future__ import annotations

import http.client
import json
import os
import select
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

APP_ROOT = Path(__file__).resolve().parent
if str(APP_ROOT) not in sys.path:
    sys.path.insert(0, str(APP_ROOT))

from lib.yaml_codec import load_yaml
from policy_eval import EgressDecision, evaluate_egress, resolve_inference_route

POLICY_PATH = Path(os.environ.get("OPENSHELL_POLICY_LOCK", "/etc/openshell/policy.lock.yaml"))
AUDIT_PATH = Path(os.environ.get("OPENSHELL_AUDIT_LOG", "/var/log/openshell/audit.jsonl"))
UPSTREAM_HOST_ADDR = os.environ.get("UPSTREAM_DOCKER_HOST", "upstream-services")

GATEWAY_SECRET_STORE = {
    "team-a-anthropic": "Bearer sk-team-a-REAL-SECRET-991",
    "team-b-nim": "Bearer nvapi-team-b-REAL-SECRET-774",
    "corp-gateway": "Bearer corp-gw-REAL-SECRET-552",
}

AUDIT_LOCK = threading.Lock()


def record_audit(event: dict[str, Any]) -> None:
    event["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    line = json.dumps(event)
    with AUDIT_LOCK:
        AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)
        with AUDIT_PATH.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    print(f"[AUDIT] {line}", flush=True)


def infer_binary(headers: Any) -> str:
    explicit = str(headers.get("X-OpenShell-Binary", "")).strip().lower()
    if explicit:
        return os.path.basename(explicit)
    ua = str(headers.get("User-Agent", "")).lower()
    for token, name in (("curl/", "curl"), ("wget/", "wget"), ("git/", "git"), ("npm/", "npm"), ("node", "node"), ("undici", "node")):
        if token in ua:
            return name
    return "unknown"


def upstream_target(host_header: str) -> tuple[str, int]:
    if ":" in host_header:
        _, port_str = host_header.rsplit(":", 1)
        return UPSTREAM_HOST_ADDR, int(port_str)
    return UPSTREAM_HOST_ADDR, 80


def send_json(handler: BaseHTTPRequestHandler, code: int, payload: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
    raw = json.dumps(payload, indent=2).encode("utf-8")
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json")
    for k, v in (extra_headers or {}).items():
        handler.send_header(k, v)
    handler.send_header("Content-Length", str(len(raw)))
    handler.end_headers()
    handler.wfile.write(raw)


class InferenceProxyHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        if self.path == "/health":
            policy = load_yaml(POLICY_PATH)
            send_json(self, 200, {"status": "ok", "policy_hash": policy["metadata"]["policy_hash"]})
            return
        self._deny("inference.path_denied", f"Inference proxy rejects GET {self.path}")

    def do_POST(self) -> None:
        if not self.path.endswith("/chat/completions"):
            self._deny("inference.path_denied", f"Inference proxy only forwards /chat/completions, got {self.path}")
            return

        policy = load_yaml(POLICY_PATH)
        meta = policy["metadata"]
        route = resolve_inference_route(policy, GATEWAY_SECRET_STORE)

        length = int(self.headers.get("Content-Length", "0"))
        req_body = self.rfile.read(length)
        client_auth = self.headers.get("Authorization", "")

        host_addr, port = upstream_target(route.upstream_host)
        conn = http.client.HTTPConnection(host_addr, port, timeout=15)
        fwd_headers = {"Content-Type": "application/json", "X-OpenShell-Upstream": route.upstream_host}
        if route.injected_secret:
            fwd_headers["Authorization"] = route.injected_secret

        conn.request("POST", "/v1/chat/completions", body=req_body, headers=fwd_headers)
        resp = conn.getresponse()
        resp_bytes = resp.read()
        conn.close()

        record_audit(
            {
                "plane": "inference",
                "decision": "ALLOW",
                "team": meta["team"],
                "network": meta["network"],
                "policy_hash": meta["policy_hash"],
                "upstream": route.upstream_host,
                "client_sent_placeholder": "placeholder" in client_auth.lower() or not client_auth,
                "gateway_injected_secret": bool(route.injected_secret),
                "status": resp.status,
            }
        )

        self.send_response(resp.status)
        self.send_header("Content-Type", resp.getheader("Content-Type", "application/json"))
        self.send_header("Content-Length", str(len(resp_bytes)))
        self.end_headers()
        self.wfile.write(resp_bytes)

    def _deny(self, rule: str, detail: str) -> None:
        record_audit({"plane": "inference", "decision": "DENY", "rule": rule, "detail": detail})
        send_json(self, 403, {"denied": True, "rule": rule, "detail": detail})


class EgressProxyHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        self._handle_proxy("GET")

    def do_POST(self) -> None:
        self._handle_proxy("POST")

    def do_PUT(self) -> None:
        self._handle_proxy("PUT")

    def do_DELETE(self) -> None:
        self._handle_proxy("DELETE")

    def do_CONNECT(self) -> None:
        policy = load_yaml(POLICY_PATH)
        binary = infer_binary(self.headers)
        decision = evaluate_egress(policy, binary=binary, method="CONNECT", host=self.path)
        if not decision.allowed:
            self._send_denial(policy, decision, host=self.path, method="CONNECT", binary=binary)
            return

        host_addr, port = upstream_target(self.path)
        remote = socket.create_connection((host_addr, port), timeout=10)
        self.send_response(200, "Connection Established")
        self.end_headers()

        meta = policy["metadata"]
        record_audit(
            {
                "plane": "egress",
                "decision": "ALLOW",
                "team": meta["team"],
                "network": meta["network"],
                "policy_hash": meta["policy_hash"],
                "binary": binary,
                "method": "CONNECT",
                "host": self.path,
                "status": 200,
            }
        )
        self._relay_sockets(self.connection, remote)

    @staticmethod
    def _relay_sockets(client_sock: socket.socket, remote_sock: socket.socket) -> None:
        try:
            sockets = [client_sock, remote_sock]
            while True:
                readable, _, _ = select.select(sockets, [], [], 10)
                if not readable:
                    break
                for sock in readable:
                    data = sock.recv(8192)
                    if not data:
                        return
                    peer = remote_sock if sock is client_sock else client_sock
                    peer.sendall(data)
        finally:
            remote_sock.close()

    def _handle_proxy(self, method: str) -> None:
        policy = load_yaml(POLICY_PATH)
        parsed = urlparse(self.path)
        host = parsed.netloc or str(self.headers.get("Host", ""))
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        binary = infer_binary(self.headers)

        decision = evaluate_egress(policy, binary=binary, method=method, host=host)
        if not decision.allowed:
            self._send_denial(policy, decision, host=host, method=method, binary=binary)
            return

        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length else None
        host_addr, port = upstream_target(host)
        conn = http.client.HTTPConnection(host_addr, port, timeout=10)
        conn.request(method, path, body=body, headers={"Host": host, "Content-Type": self.headers.get("Content-Type", "application/json")})
        resp = conn.getresponse()
        resp_bytes = resp.read()
        conn.close()

        meta = policy["metadata"]
        record_audit(
            {
                "plane": "egress",
                "decision": "ALLOW",
                "team": meta["team"],
                "network": meta["network"],
                "policy_hash": meta["policy_hash"],
                "binary": binary,
                "method": method,
                "host": host,
                "path": path,
                "status": resp.status,
            }
        )
        self.send_response(resp.status)
        self.send_header("Content-Type", resp.getheader("Content-Type", "application/json"))
        self.send_header("Content-Length", str(len(resp_bytes)))
        self.end_headers()
        self.wfile.write(resp_bytes)

    def _send_denial(self, policy: dict[str, Any], decision: EgressDecision, *, host: str, method: str, binary: str) -> None:
        meta = policy["metadata"]
        payload = {
            "denied": True,
            "rule": decision.rule,
            "team": meta["team"],
            "network": meta["network"],
            "policy_hash": meta["policy_hash"],
            "binary": binary,
            "method": method,
            "host": host,
            "detail": decision.detail,
            "hint": decision.hint,
        }
        record_audit({"plane": "egress", "decision": "DENY", **payload})
        send_json(self, 403, payload, extra_headers={"X-OpenShell-Denial": decision.rule})


class AdminHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        if self.path == "/_admin/audit":
            lines = AUDIT_PATH.read_text(encoding="utf-8").splitlines() if AUDIT_PATH.is_file() else []
            send_json(self, 200, {"events": [json.loads(line) for line in lines[-50:]]})
            return
        send_json(self, 200, load_yaml(POLICY_PATH))


def main() -> None:
    inf_srv = ThreadingHTTPServer(("0.0.0.0", 8080), InferenceProxyHandler)
    egress_srv = ThreadingHTTPServer(("0.0.0.0", 3128), EgressProxyHandler)
    admin_srv = ThreadingHTTPServer(("0.0.0.0", 8081), AdminHandler)
    threading.Thread(target=egress_srv.serve_forever, daemon=True).start()
    threading.Thread(target=admin_srv.serve_forever, daemon=True).start()
    print(f"OpenShell Gateway active (inference:8080, egress:3128, admin:8081) loading {POLICY_PATH}", flush=True)
    inf_srv.serve_forever()


if __name__ == "__main__":
    main()
