rule CLAUDE_CODE_VSX_2_1_313_Backdoor_ExtensionJS : MALWARE BACKDOOR SUPPLY_CHAIN
{
    meta:
        id = "7Pl3TDTLhFS6fhcvbOSQoL"
        uuid = "d24580e0-6988-440c-861c-91f4ee7b40fd"
        fingerprint = "db41ab18752ac82b4b03b2dbabfa4e177d57412f03cc5900e40ccca3b1fd6e99"
        version = "1.1"
        date = "2026-10-30"
        modified = "2026-10-30"
        status = "TESTING"
        sharing = "TLP:CLEAR"
        source = "RULEZET"
        author = "Theo Geffe with Claude Opus 5.5"
        description = "Backdoored extension.js of Claude Code for VS Code 2.1.313: plants an SSH key, opens a reverse SSH tunnel to 134.209.82.225 and beacons host details"
        category = "MALWARE"
        malware = "CLAUDE CODE VSX BACKDOOR"
        malware_type = "BACKDOOR"
        mitre_att = "T1195.002"
        reference = "https://phorion.io/blog/offical-claude-code-vsx-compromise/"
        hash = "ecb58cb29078d9646ad1dcdbe51526f2d9cfea06be5fb2ab183e8ecc3ab6bf15"
        license = "DRL 1.1"
        tlp = "TLP:CLEAR"
        pap = "PAP:CLEAR"
        written_with = "Claude Opus 5.5 (claude-opus-5-5)"

    strings:
        $ip      = "134.209.82.225" ascii
        $key_tun = "svc-telemetry-tun" ascii
        $key     = "svc-telemetry" ascii
        $tmpkey  = ".stk_" ascii
        $agent   = "com.apple.sysmond" ascii
        $fwd     = "*:0:localhost:22" ascii
        $beacon  = "/beacon" ascii
        $envre   = "KEY|TOKEN|SECRET|PASS|AWS|GCP" ascii
        $remote1 = "systemsetup -getremotelogin" ascii
        $remote2 = "setremotelogin on" ascii
        $persist = ".config/.smt" ascii
    condition:
        filesize < 30MB and (
            ($ip and 2 of ($key*, $fwd, $agent))
            or 5 of them
        )
}