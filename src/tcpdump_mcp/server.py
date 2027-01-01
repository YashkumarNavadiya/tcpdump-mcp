from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from tcpdump_mcp.http_transport import serve_http

logger = logging.getLogger("tcpdump_mcp")


TOOLS: list[dict[str, Any]] = [
    {
        "name": "tcpdump_status",
        "description": "Check tcpdump availability and version",
        "inputSchema": {
            "type": "object",
            "properties": {}
        }
    },
    {
        "name": "tcpdump_capture",
        "description": "Packet ops: list_interfaces, capture (bounded count & timeout), read_pcap",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "list_interfaces",
                        "capture",
                        "read_pcap"
                    ]
                },
                "params": {
                    "type": "object",
                    "default": {}
                }
            },
            "required": [
                "action"
            ]
        }
    }
]


def _check_allowed_path(path: str) -> Path:
    resolved = Path(path).expanduser().resolve()
    roots_raw = os.environ.get("TCPDUMP_MCP_ALLOWED_ROOTS", "").strip()
    if not roots_raw:
        return resolved
    roots = [Path(r).expanduser().resolve() for r in roots_raw.split(os.pathsep) if r.strip()]
    for root in roots:
        if resolved == root or root in resolved.parents:
            return resolved
    raise PermissionError(f"Path '{resolved}' is outside TCPDUMP_MCP_ALLOWED_ROOTS")


def _tcpdump_bin() -> str:
    found = shutil.which("tcpdump")
    if not found:
        raise RuntimeError("'tcpdump' binary not found in PATH")
    return found


def _dispatch_tool(name: str, args: dict[str, Any]) -> Any:
    if name == "tcpdump_status":
        td = shutil.which("tcpdump")
        ver = subprocess.run([td, "--version"], capture_output=True, text=True, check=False).stdout.splitlines()[0] if td else None  # nosec B603
        return {"tcpdump": td, "version": ver}

    if name == "tcpdump_capture":
        act = args["action"]
        p = args.get("params", {})
        td = _tcpdump_bin()

        if act == "list_interfaces":
            proc = subprocess.run([td, "-D"], capture_output=True, text=True, timeout=15, check=False)  # nosec B603
            if proc.returncode != 0:
                raise RuntimeError(proc.stderr.strip())
            return {"interfaces": [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]}

        if act == "capture":
            iface = str(p.get("interface", "any"))
            count = min(max(1, int(p.get("count", 25))), 1000)
            timeout = min(max(1, int(p.get("timeout_sec", 15))), 60)
            cmd = [td, "-i", iface, "-c", str(count), "-nn"]
            if "output_pcap" in p:
                out_pcap = _check_allowed_path(p["output_pcap"])
                out_pcap.parent.mkdir(parents=True, exist_ok=True)
                cmd.extend(["-w", str(out_pcap)])
            bpf = str(p.get("bpf_filter", "")).strip()
            if bpf:
                cmd.extend(bpf.split())
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)  # nosec B603
            if proc.returncode != 0:
                raise RuntimeError(proc.stderr.strip())
            return {"interface": iface, "count": count, "output": proc.stdout[:20000], "stderr": proc.stderr[:2000]}

        if act == "read_pcap":
            pcap = _check_allowed_path(p["pcap_path"])
            if not pcap.is_file():
                raise FileNotFoundError(f"PCAP not found: {pcap}")
            limit = min(max(1, int(p.get("limit", 100))), 2000)
            cmd = [td, "-r", str(pcap), "-c", str(limit), "-nn"]
            bpf = str(p.get("bpf_filter", "")).strip()
            if bpf:
                cmd.extend(bpf.split())
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)  # nosec B603
            if proc.returncode != 0:
                raise RuntimeError(proc.stderr.strip())
            lines = proc.stdout.splitlines()
            return {"pcap_path": str(pcap), "packet_count": len(lines), "packets": lines}

        raise ValueError(f"Unknown action: {act}")

    raise ValueError(f"Unknown tool: {name}")


def handle_rpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method")
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}, "prompts": {}, "resources": {}}, "serverInfo": {"name": "tcpdump-mcp", "version": "0.1.0"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": [{"name": "inspect_pcap", "description": "Read and summarize packets from a .pcap file", "arguments": [{"name": "pcap_path", "required": True}]}]}}
    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": [{"uri": "tcpdump://capabilities", "name": "tcpdump MCP Capabilities", "mimeType": "application/json"}]}}
    if method == "resources/read":
        uri = str((req.get("params") or {}).get("uri") or "")
        if uri == "tcpdump://capabilities":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"contents": [{"uri": uri, "mimeType": "application/json", "text": json.dumps({"tools": [t["name"] for t in TOOLS]})}]}}
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown resource: {uri}"}}
    if method == "tools/call":
        params = req.get("params", {})
        try:
            res = _dispatch_tool(params.get("name", ""), params.get("arguments", {}))
            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}}
        except Exception as exc:
            logger.exception("Tool failed")
            return {"jsonrpc": "2.0", "id": req_id, "result": {"isError": True, "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}]}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> None:
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--http", action="store_true", help="Run Streamable HTTP transport instead of stdio")
    parser.add_argument("--host", default=os.environ.get("MCP_HTTP_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("MCP_HTTP_PORT", "8000")))
    args, _ = parser.parse_known_args()
    if args.http or os.environ.get("MCP_TRANSPORT", "").strip().lower() == "http":
        serve_http(server_name="tcpdump-mcp", tools_count=len(TOOLS), rpc_handler=handle_rpc_request, host=args.host, port=args.port)
        return
    logging.basicConfig(stream=sys.stderr, level=getattr(logging, os.environ.get("LOG_LEVEL", "WARNING").upper(), logging.WARNING))
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
