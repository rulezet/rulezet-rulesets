rule Storm0558_PowerMagic_Backdoor {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects PowerMagic PowerShell backdoor used by Storm-0558"
        actor = "Storm-0558"
        date = "2026-03-24"
        reference = "https://www.microsoft.com/en-us/security/blog/2023/07/14/analysis-of-storm-0558-techniques-for-unauthorized-email-access/"
        threat_level = "Critical"
    strings:
        $ps1 = "Register-ScheduledTask" ascii nocase
        $ps2 = "graph.microsoft.com" ascii nocase
        $ps3 = "Net.WebClient" ascii nocase
        $token = "Authorization: Bearer" ascii nocase
        $dead_drop1 = "/drive/root:/" ascii nocase
        $dead_drop2 = "mailFolders" ascii nocase
    condition:
        filesize < 500KB and
        ($ps1 and $ps2 and $ps3) and
        ($token or $dead_drop1 or $dead_drop2)
}