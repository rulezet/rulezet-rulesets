rule APT_Turla_Kazuar_v3 {
    meta:
        description = "Detects Turla Kazuar v3 advanced .NET espionage backdoor"
        author = "Dragon-ThreatResearchHQ"
        date = "2024-02-15"
        last_modified = "2026-03-01"
        reference = "https://unit42.paloaltonetworks.com/kazuar-toolset/"
        severity = "Critical"
        mitre_technique = "T1055.004"

    strings:
        $net = "_CorDllMain" ascii
        $net_exe = "_CorExeMain" ascii

                $cmd1 = "cmd_shell" ascii wide
        $cmd2 = "cmd_exec" ascii wide
        $cmd3 = "cmd_inject" ascii wide
        $cmd4 = "cmd_task" ascii wide

                $anti1 = "VirtualBox" ascii wide nocase
        $anti2 = "VMware" ascii wide nocase
        $anti3 = "CheckRemoteDebuggerPresent" ascii

                $enc1 = "RijndaelManaged" ascii
        $enc2 = "CreateDecryptor" ascii

    condition:
        uint16(0) == 0x5A4D and
        ($net or $net_exe) and
        (
            3 of ($cmd*) and
            2 of ($anti*) and
            1 of ($enc*)
        )
}