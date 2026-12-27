import json
from unittest.mock import MagicMock, patch
from tcpdump_mcp.server import TOOLS, handle_rpc_request


def test_tcpdump_tools():
    assert len(TOOLS) == 2
    init = handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init["result"]["serverInfo"]["name"] == "tcpdump-mcp"

    with patch("tcpdump_mcp.server.shutil.which", return_value="/usr/bin/tcpdump"), patch(
        "tcpdump_mcp.server.subprocess.run", return_value=MagicMock(returncode=0, stdout="1.eth0\n2.lo\n", stderr="")
    ):
        res = handle_rpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "tcpdump_capture", "arguments": {"action": "list_interfaces"}}})
        data = json.loads(res["result"]["content"][0]["text"])
        assert "1.eth0" in data["interfaces"]
