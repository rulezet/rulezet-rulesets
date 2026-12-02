rule Strix_Run_Record
{
    meta:
        description = "Strix run record run.json from a strix_runs/<run>/ folder (keys written by strix/report/state.py)"
        author = "ThreatDefence"
        date = "2026-11-21"
        reference = "https://github.com/usestrix/strix"
        confidence = "medium"
    strings:
        $k1 = "\"run_id\"" ascii
        $k2 = "\"run_name\"" ascii
        $k3 = "\"targets_info\"" ascii
        $k4 = "\"llm_usage\"" ascii
        $k5 = "\"auth_mode\"" ascii
    condition:
        filesize < 5MB and uint8(0) == 0x7b and all of them
}