rule HexStrike_MCP_Client_Config
{
    meta:
        description = "MCP client configuration (Claude Desktop, Cursor, VS Code and similar) that wires an assistant to a HexStrike server"
        author = "ThreatDefence"
        date = "2026-11-21"
        reference = "https://github.com/0x4m4/hexstrike-ai"
        confidence = "high"
    strings:
        $m = "mcpServers" ascii
        $h = "hexstrike_mcp.py" ascii
        $p = ":8888" ascii
    condition:
        filesize < 256KB and $m and $h and $p
}