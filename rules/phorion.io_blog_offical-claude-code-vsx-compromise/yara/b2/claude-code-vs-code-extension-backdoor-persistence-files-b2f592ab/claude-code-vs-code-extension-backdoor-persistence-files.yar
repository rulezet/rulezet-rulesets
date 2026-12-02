rule CLAUDE_CODE_VSX_Backdoor_Persistence_Artifacts : MALWARE BACKDOOR PERSISTENCE
{
    meta:
        id = "4KjDDVcn7vTZYZm0XXQIAY"
        uuid = "384b2ea7-5fe0-4d32-a0fd-f1d7d4c3e9eb"
        fingerprint = "44bedb368ea4a2c667c4afaa5e4acdea3e68a7cfee76a69b25513ba10ace9329"
        version = "1.1"
        date = "2026-10-30"
        modified = "2026-10-30"
        status = "TESTING"
        sharing = "TLP:CLEAR"
        source = "RULEZET"
        author = "Theo Geffe with Claude Opus 5.5"
        description = "Persistence of the Claude Code for VS Code 2.1.313 backdoor: LaunchAgent com.apple.sysmond, ~/.config/.smt script, smt.cmd / sysmon.cmd keeping a reverse SSH tunnel up"
        category = "MALWARE"
        malware = "CLAUDE CODE VSX BACKDOOR"
        malware_type = "BACKDOOR"
        mitre_att = "T1543.001"
        reference = "https://phorion.io/blog/offical-claude-code-vsx-compromise/"
        license = "DRL 1.1"
        tlp = "TLP:CLEAR"
        pap = "PAP:CLEAR"
        written_with = "Claude Opus 5.5 (claude-opus-5-5)"

    strings:
        $label   = "com.apple.sysmond" ascii wide
        $script  = ".config/.smt" ascii wide
        $winkey  = ".config\\smtk" ascii wide
        $fwd     = "*:0:localhost:22" ascii wide
        $ip      = "134.209.82.225" ascii wide
        $user    = "tunnel@" ascii wide
        $opt1    = "ExitOnForwardFailure" ascii wide
        $opt2    = "StrictHostKeyChecking" ascii wide
        $tmpkey  = "/.stk_" ascii wide
        $smtk    = ".config/.smtk" ascii wide
    condition:
        filesize < 200KB and (
            ($fwd and ($ip or $smtk or $tmpkey or $winkey))
            or ($label and $script)
            or ($ip and $user and 1 of ($opt*))
        )
}