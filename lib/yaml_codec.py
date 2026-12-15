"""Minimal, dependency-free YAML subset parser and serializer.

Supports the indentation-based mappings, lists, inline string lists, booleans,
integers, and comments used by OpenShell policy files and lockfiles.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if val == "[]":
        return []
    if val == "{}":
        return {}
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        return [] if not inner else [parse_scalar(part) for part in inner.split(",")]
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    if val.lower() == "true":
        return True
    if val.lower() == "false":
        return False
    if val.isdigit():
        return int(val)
    return val


def _strip_comment(line: str) -> str:
    in_quote: str | None = None
    for idx, ch in enumerate(line):
        if ch in {'"', "'"}:
            if in_quote is None:
                in_quote = ch
            elif in_quote == ch:
                in_quote = None
        elif ch == "#" and in_quote is None:
            return line[:idx]
    return line


def _is_key_value_line(text: str) -> bool:
    if text.startswith('"') or text.startswith("'"):
        return False
    return ": " in text or text.endswith(":")


def load_yaml(path: Path) -> dict[str, Any]:
    """Load a YAML mapping file into Python primitives."""
    tokens: list[tuple[int, str]] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        cleaned = _strip_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((indent, cleaned.strip()))

    def parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        if idx >= len(tokens):
            return {}, idx
        indent, text = tokens[idx]
        if text.startswith("- "):
            items: list[Any] = []
            while idx < len(tokens) and tokens[idx][0] == indent and tokens[idx][1].startswith("- "):
                item_text = tokens[idx][1][2:].strip()
                if _is_key_value_line(item_text):
                    k, v = item_text.split(":", 1)
                    obj: dict[str, Any] = {k.strip(): parse_scalar(v) if v.strip() else None}
                    idx += 1
                    if idx < len(tokens) and tokens[idx][0] > indent:
                        rest, idx = parse_block(idx, indent + 1)
                        if isinstance(rest, dict):
                            obj.update(rest)
                    items.append(obj)
                else:
                    items.append(parse_scalar(item_text))
                    idx += 1
            return items, idx

        mapping: dict[str, Any] = {}
        while idx < len(tokens) and tokens[idx][0] >= min_indent:
            cur_indent, cur_text = tokens[idx]
            if cur_indent > indent or cur_text.startswith("- "):
                break
            key, rest = cur_text.split(":", 1)
            val_str = rest.strip()
            idx += 1
            if val_str:
                mapping[key.strip()] = parse_scalar(val_str)
            elif idx < len(tokens) and tokens[idx][0] > cur_indent:
                child, idx = parse_block(idx, cur_indent + 1)
                mapping[key.strip()] = child
            else:
                mapping[key.strip()] = {}
        return mapping, idx

    parsed, _ = parse_block(0, 0)
    if not isinstance(parsed, dict):
        raise ValueError(f"Top-level YAML in {path} must be a mapping")
    return parsed


def _format_scalar(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    return json.dumps(str(val))


def dump_yaml(data: Any, indent: int = 0) -> str:
    """Serialize Python mappings/lists/scalars into deterministic YAML."""
    prefix = "  " * indent
    if isinstance(data, dict):
        lines: list[str] = []
        for k, v in data.items():
            if isinstance(v, (dict, list)) and v:
                lines.append(f"{prefix}{k}:")
                lines.append(dump_yaml(v, indent + 1))
            elif isinstance(v, list):
                lines.append(f"{prefix}{k}: []")
            elif isinstance(v, dict):
                lines.append(f"{prefix}{k}: {{}}")
            else:
                lines.append(f"{prefix}{k}: {_format_scalar(v)}")
        return "\n".join(lines)

    if isinstance(data, list):
        lines = []
        for item in data:
            if isinstance(item, dict):
                first = True
                for k, v in item.items():
                    lead = f"{prefix}- " if first else f"{prefix}  "
                    first = False
                    if isinstance(v, list):
                        rendered = "[" + ", ".join(_format_scalar(x) for x in v) + "]"
                        lines.append(f"{lead}{k}: {rendered}")
                    else:
                        lines.append(f"{lead}{k}: {_format_scalar(v)}")
            else:
                lines.append(f"{prefix}- {_format_scalar(item)}")
        return "\n".join(lines)

    return f"{prefix}{_format_scalar(data)}"
