rule APT_FamousSparrow_SparroWocky_Backdoor {
    meta:
        description = "Detects SparroWocky C++ modular backdoor artifacts in memory or decrypted binaries"
        author = "Dragon-ThreatResearchHQ"
        reference = "https://www.welivesecurity.com/en/eset-research/beware-sparrowock-backdoor-bites-commands-catch/"
        threat_actor = "FamousSparrow"
        malware_family = "SparroWocky"
        date = "2026-09-24"
        hash1 = "44f0a22b143b79fa760bf31e14c8fff714c8a2a1"
        hash2 = "9aa9ff61bc63ccab9074fe837f39c980ca9ddc8c"
    strings:
                $poem = "Jabberwock" ascii wide
                $pipe = "\\\\.\\pipe\\ccpipe" ascii wide
                $cmd_shell = "cmd.exe /c" ascii wide
    condition:
        $pipe or ($poem and $cmd_shell)
}