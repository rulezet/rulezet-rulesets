rule Strix_Package
{
    meta:
        description = "Strix AI pentest agent package files (pip strix-agent), or a fork that keeps its strings"
        author = "ThreatDefence"
        date = "2026-11-21"
        reference = "https://github.com/usestrix/strix"
        confidence = "high"
    strings:
        $s1 = "strix.gateway.scarf.sh" ascii
        $s2 = "phc_7rO3XRuNT5sgSKAl6HDIrWdSGh1COzxw0vxVIAR6vVZ" ascii
        $s3 = "usestrix/strix-sandbox" ascii
        $s4 = "strix-run-id" ascii
        $s5 = "You are an advanced AI application security validation agent" ascii
        $s6 = "strix_runs" ascii
        $s7 = "STRIX_LLM" ascii
    condition:
        filesize < 5MB and 2 of them
}