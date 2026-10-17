rule APT_Gamaredon_PteroPSDoor {
    meta:
        description = "Detects Gamaredon PteroPSDoor PowerShell backdoor"
        author = "Dragon-ThreatResearchHQ"
        reference = "https://www.welivesecurity.com/en/eset-research/gamaredon-2025-leveraging-tunnels-workers-dead-drops-new-alliances/"
        threat_actor = "Gamaredon / Shuckworm"
        malware_family = "PteroPSDoor"
        date = "2026-09-24"
        hash1 = "F045E11EEA6AF11867380141C1E1888F433B5342"
    strings:
        $ps_header = "powershell" ascii wide nocase
        $c2_worker = ".workers.dev" ascii wide
        $c2_tunnel = ".trycloudflare.com" ascii wide
        $telegraph = "api.telegra.ph" ascii wide
        $s3_wasabi = "wasabisys.com" ascii wide
    condition:
        $ps_header and ($c2_worker or $c2_tunnel or $telegraph or $s3_wasabi)
}