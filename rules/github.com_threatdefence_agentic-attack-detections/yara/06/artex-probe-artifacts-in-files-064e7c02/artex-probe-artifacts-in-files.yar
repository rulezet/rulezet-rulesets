rule ARTEX_Probe_Artifacts_In_Files
{
    meta:
        description = "Files carrying ARTEX probe markers, such as test files the agents write to prove write access"
        author = "ThreatDefence"
        date = "2026-11-20"
        reference = "https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks"
        confidence = "medium"
    strings:
        $m1 = "ARTEX_WRITE_PROBE" ascii wide
        $m2 = "ARTX_PERSIST_OK" ascii wide
        $m3 = "artex_control_marker_zz9q" ascii wide
        $m4 = "### ARTX-AGENT" ascii wide
        $m5 = /artex-probe-[0-9]{5}/ ascii wide
        $m6 = "ArtexProbe" ascii wide
    condition:
        filesize < 5MB and any of them
}