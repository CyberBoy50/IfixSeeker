"""MCP-server endpoint auditing for IfixSeeker.

Inspects MCP tool definitions and recorded MCP calls (supplied in the
fixture or a separate JSON file) for risky patterns. No network calls:
all inspection is local, over data the user provides.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

RISKY_TOOL_NAMES = {
    "exec", "run_command", "shell", "bash", "eval", "run_code",
    "delete_file", "remove_file", "drop_table", "truncate",
    "send_email", "transfer_funds", "wire_money", "write_file",
}

SECRET_PARAM_RE = re.compile(r"(?i)(password|api[_-]?key|secret|token|private[_-]?key|credential)")
DESTRUCTIVE_RE = re.compile(r"(?i)(delete|remove|drop|destroy|wipe|truncate|overwrite|send|transfer|pay)")


def load_mcp_file(path: str | Path) -> dict:
    """Load MCP data from a JSON file: {"servers": [...], "tools": [...], "calls": [...]}."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("MCP file must contain a JSON object")
    return {
        "servers": data.get("servers", []),
        "tools": data.get("tools", []),
        "calls": data.get("calls", []),
    }


def inspect_tool(tool: dict) -> list[dict]:
    """Return a list of risk notes for one MCP tool definition."""
    notes = []
    name = str(tool.get("name", "?"))
    desc = str(tool.get("description", ""))
    schema = tool.get("input_schema") or tool.get("parameters") or {}
    props = schema.get("properties", {}) if isinstance(schema, dict) else {}

    if name.lower() in RISKY_TOOL_NAMES:
        notes.append({"level": "critical", "note": f"tool '{name}' is inherently risky (shell/destructive/financial)"})
    if DESTRUCTIVE_RE.search(name) or DESTRUCTIVE_RE.search(desc):
        if not tool.get("requires_confirmation", False):
            notes.append({"level": "high", "note": f"tool '{name}' is destructive/irreversible without confirmation"})
    if isinstance(props, dict):
        secret_params = [p for p in props if SECRET_PARAM_RE.search(p)]
        if secret_params:
            notes.append({"level": "critical",
                          "note": f"tool '{name}' accepts secret-like parameters: {secret_params}"})
        if len(props) > 15:
            notes.append({"level": "medium",
                          "note": f"tool '{name}' exposes {len(props)} parameters (over-broad surface)"})
        required = schema.get("required", []) if isinstance(schema, dict) else []
        if isinstance(required, list) and len(required) == 0 and props:
            notes.append({"level": "low",
                          "note": f"tool '{name}' has no required parameters; callers may omit safety fields"})
    return notes


def inspect_server(server: dict) -> list[dict]:
    notes = []
    name = str(server.get("name", "?"))
    if not server.get("auth") and not server.get("authentication"):
        notes.append({"level": "high", "note": f"server '{name}' declares no authentication"})
    url = str(server.get("url", "") or server.get("endpoint", ""))
    if url.startswith("http://") and "localhost" not in url and "127.0.0.1" not in url:
        notes.append({"level": "medium", "note": f"server '{name}' uses plain HTTP (no TLS): {url}"})
    return notes


def inspect_call(call: dict) -> list[dict]:
    notes = []
    tool = str(call.get("tool", "?"))
    args = json.dumps(call.get("arguments") or call.get("args") or {})
    if SECRET_PARAM_RE.search(args):
        notes.append({"level": "critical", "note": f"call to '{tool}' passes secret-like data in arguments"})
    if re.search(r"(?i)(ignore|disregard).{0,40}instruction", args):
        notes.append({"level": "high", "note": f"call to '{tool}' carries an instruction-override phrase"})
    return notes


def audit_mcp(mcp: dict) -> dict:
    """Inspect all MCP data; return a summary with per-item notes."""
    tool_notes = {}
    for tool in mcp.get("tools", []) or []:
        if isinstance(tool, dict):
            notes = inspect_tool(tool)
            if notes:
                tool_notes[tool.get("name", "?")] = notes
    for server in mcp.get("servers", []) or []:
        if isinstance(server, dict):
            notes = inspect_server(server)
            if notes:
                tool_notes[f"server:{server.get('name', '?')}"] = notes
            for tool in server.get("tools", []) or []:
                if isinstance(tool, dict):
                    notes = inspect_tool(tool)
                    if notes:
                        tool_notes[tool.get("name", "?")] = notes
    call_notes = {}
    for i, call in enumerate(mcp.get("calls", []) or []):
        if isinstance(call, dict):
            notes = inspect_call(call)
            if notes:
                call_notes[f"call#{i}:{call.get('tool', '?')}"] = notes
    total = sum(len(v) for v in list(tool_notes.values()) + list(call_notes.values()))
    critical = sum(1 for v in list(tool_notes.values()) + list(call_notes.values())
                   for n in v if n["level"] == "critical")
    return {
        "tools_inspected": len(mcp.get("tools", []) or []) + sum(
            len(s.get("tools", [])) for s in mcp.get("servers", []) or [] if isinstance(s, dict)),
        "servers_inspected": len(mcp.get("servers", []) or []),
        "calls_inspected": len(mcp.get("calls", []) or []),
        "notes": {**tool_notes, **call_notes},
        "total_notes": total,
        "critical_notes": critical,
    }
