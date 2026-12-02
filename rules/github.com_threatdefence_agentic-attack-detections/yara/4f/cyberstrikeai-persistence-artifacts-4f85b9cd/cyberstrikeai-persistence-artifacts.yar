rule CyberStrikeAI_Persistence_Artifacts
{
    meta:
        description = "Persistence the CyberStrikeAI implant writes: a .bashrc line ending in # cs, or the com.apple.systemupdate LaunchAgent"
        author = "ThreatDefence"
        date = "2026-11-21"
        reference = "https://github.com/AIPentest/CyberStrikeAI"
        confidence = "medium"
    strings:
        $bashrc = /\(nohup [^\n]{1,512} &>\/dev\/null &\) # cs/ ascii
        $label = "<string>com.apple.systemupdate</string>" ascii
        $keep = "<key>KeepAlive</key><true/>" ascii
    condition:
        filesize < 1MB and ($bashrc or ($label and $keep))
}