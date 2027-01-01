# tcpdump-mcp

[![Tcpdump MCP server](https://mcprush.com/badge/tcpdump-mcp/card.svg)](https://mcprush.com/to/tcpdump-mcp?ref=badge)

[![PyPI](https://img.shields.io/pypi/v/tcpdump-mcp.svg)](https://pypi.org/project/tcpdump-mcp/) [![CI](https://github.com/YashkumarNavadiya/tcpdump-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/YashkumarNavadiya/tcpdump-mcp/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![MCP Registry](https://img.shields.io/badge/MCP_Registry-Published-38bdf8.svg)](https://registry.modelcontextprotocol.io/)

Token-efficient Model Context Protocol (MCP) server for tcpdump (interface discovery, bounded packet capture, and .pcap inspection)

## Highlights

- **Zero runtime dependencies** — pure Python standard library (`urllib`, `json`, `subprocess`, `ssl`), minimal supply-chain footprint.
- **Token-efficient output** — compact structured JSON responses designed to conserve LLM context.
- **Dual transport** — `stdio` (default for desktop clients) and `--http` (Streamable HTTP on `127.0.0.1:8000/mcp`).

## Quickstart & Client Configuration

### Claude Desktop / Cursor / VS Code (`uvx`)

```json
{
  "mcpServers": {
    "tcpdump": {
      "command": "uvx",
      "args": [
        "tcpdump-mcp"
      ],
      "env": {
        "TCPDUMP_MCP_ALLOWED_ROOTS": "your-tcpdump-mcp-allowed-roots"
      }
    }
  }
}
```

### CLI Usage (`pip` / `pipx`)

```bash
pip install tcpdump-mcp
tcpdump-mcp           # stdio (default)
tcpdump-mcp --http    # Streamable HTTP on 127.0.0.1:8000/mcp
```

## Tools (2)

| Tool | Description | Parameters |
|---|---|---|
| `tcpdump_status` | Check tcpdump availability and version | — |
| `tcpdump_capture` | Packet ops: list_interfaces, capture (bounded count & timeout), read_pcap | `action`*, `params` |

*Parameters marked with `*` are required.*

## Environment Variables

| Variable | Required | Secret | Description |
|---|---|---|---|
| `TCPDUMP_MCP_ALLOWED_ROOTS` | No | No | Configuration value for TCPDUMP_MCP_ALLOWED_ROOTS |

## Security & License

- Scanned with `bandit` and tested with `pytest` on every commit via GitHub Actions CI.
- Dependabot vulnerability alerts and automated security updates enabled.
- **License:** MIT — see [LICENSE](LICENSE).

<!-- mcp-name: io.github.YashkumarNavadiya/tcpdump-mcp -->
