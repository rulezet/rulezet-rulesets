rule ARTEX_Operator_Binary_Strings
{
    meta:
        description = "ARTEX operator binary or worker: Go program carrying ARTEX user agents, tool function names or probe placeholders"
        author = "ThreatDefence"
        date = "2026-11-20"
        reference = "https://www.reversinglabs.com/blog/threat-researchers-notebook-detection-strategies-for-artex-and-related-forks"
        confidence = "medium"
    strings:
        $go = "Go build ID:" ascii
        $ua1 = "artex-pentest/1.0" ascii
        $ua2 = "artex-readonly/1.0" ascii
        $ua3 = "artex-verify/1.0" ascii
        $ua4 = "ARTEX-worker/1.0" ascii
        $ua5 = "artex-enrich/1.0" ascii
        $ua6 = "spa-api-recon" ascii
        $fn1 = "list_findings" ascii
        $fn2 = "record_fact" ascii
        $fn3 = "shell_send" ascii
        $ph1 = "%ARTEX_PROBE_UNSET%" ascii
        $ph2 = "zzz-nonexistent-xyz123" ascii
        $ph3 = "artex_control_marker_zz9q" ascii
    condition:
        filesize < 150MB and $go and (
            (2 of ($ua*)) or
            (all of ($fn*) and 1 of ($ua*, $ph*)) or
            (1 of ($ph*) and 1 of ($ua*))
        )
}