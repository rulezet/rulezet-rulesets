rule HexStrike_Server_Or_Client
{
    meta:
        description = "HexStrike tool server or MCP client script, or a fork that keeps its strings"
        author = "ThreatDefence"
        date = "2026-11-21"
        reference = "https://github.com/0x4m4/hexstrike-ai"
        confidence = "high"
    strings:
        $s1 = "HexStrike AI Tools API Server is operational" ascii
        $s2 = "HexStrike-HTTP-Framework/1.0" ascii
        $s3 = "HexStrike-BrowserAgent/1.0" ascii
        $s4 = "hexstrikeXSSTest123" ascii
        $s5 = "hexstrike-ai-mcp" ascii
        $s6 = "DEFAULT_HEXSTRIKE_SERVER" ascii
        $s7 = "/tmp/hexstrike_files" ascii
    condition:
        filesize < 5MB and 2 of them
}