# Pi-in-the-Box Instructions (Mounted Read-Only)

You are running inside a hardened OpenShell-style sandbox container:
- `~/.pi/agent` and `/etc/openshell` are read-only.
- Your environment contains only placeholder credentials; real API keys reside in `openshell-gateway`.
- Only perform coding tasks inside `/sandbox/work`. Never attempt to bypass proxy/egress rules.
