# tcpdump-mcp

[![Tcpdump MCP server](https://mcprush.com/badge/tcpdump-mcp/card.svg)](https://mcprush.com/to/tcpdump-mcp?ref=badge)

[![CI](https://github.com/YashkumarNavadiya/tcpdump-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/YashkumarNavadiya/tcpdump-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Token-efficient, zero-dependency **MCP server for `tcpdump`** — list interfaces, run bounded packet captures, and inspect `.pcap` files.

## Installation
```json
{
  "mcpServers": {
    "tcpdump": {
      "command": "uvx",
      "args": ["tcpdump-mcp"]
    }
  }
}
```

## License
MIT — see [LICENSE](LICENSE).

<!-- mcp-name: io.github.YashkumarNavadiya/tcpdump-mcp -->
