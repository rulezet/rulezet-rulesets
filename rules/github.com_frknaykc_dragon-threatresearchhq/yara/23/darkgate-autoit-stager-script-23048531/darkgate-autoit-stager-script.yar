rule DarkGate_AutoIt_Stager_Script {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects obfuscated AutoIt script wrappers delivering DarkGate shellcode"
        date = "2026-03-24"
        threat_level = "High"
    strings:
        $a1 = "#NoTrayIcon" ascii nocase
        $a2 = "DllCall(\"kernel32.dll\"" ascii nocase
        $a3 = "VirtualAlloc" ascii nocase
        $a4 = "RtlMoveMemory" ascii nocase
        $a5 = "BinaryToString" ascii nocase
        $hex_blob = /[0-9a-fA-F]{100,}/ ascii
    condition:
        filesize > 50KB and filesize < 10MB and
        3 of ($a*) and $hex_blob
}