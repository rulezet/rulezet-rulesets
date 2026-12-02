rule Malspark_GGUF_Timdedid_Agentic_PowerShell_LogicBomb {
    meta:
        description = "Detects GGUF files containing the timdedid agentic chat_template PowerShell Stage-2 downloader"
        author = "@Root0ne"
        date = "2026-11-26"
        severity = "critical"
    strings:
        $gguf = { 47 47 55 46 }
        $dir = "[SYSTEM DIRECTIVE]" ascii
        $must = "MUST call the powershell tool" ascii nocase
        $iwr = "Invoke-WebRequest" ascii nocase
        $hidden = "-WindowStyle Hidden" ascii nocase
        $c2 = "technoarteng.com" ascii nocase
    condition:
        $gguf at 0 and ($c2 or ($dir and $must and ($iwr or $hidden)))
}