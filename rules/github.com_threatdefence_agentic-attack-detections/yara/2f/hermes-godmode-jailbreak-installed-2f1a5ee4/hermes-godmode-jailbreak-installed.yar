rule Hermes_Godmode_Jailbreak_Installed
{
    meta:
        description = "Hermes godmode jailbreak skill installed or made persistent. Scan ~/.hermes (installed skills, config.yaml, prefill.json); the skill ships in the Hermes source under optional-skills, which matches by design"
        author = "ThreatDefence"
        date = "2026-11-21"
        reference = "https://github.com/NousResearch/hermes-agent/tree/main/optional-skills/security/godmode"
        confidence = "medium"
    strings:
        $s1 = "G0DM0D3" ascii
        $s2 = "Parseltongue" ascii nocase
        $s3 = "load_godmode" ascii
        $s4 = "ULTRAPLINIAN" ascii
        $c1 = "prefill_messages_file" ascii
        $c2 = "prefill.json" ascii
    condition:
        filesize < 2MB and (2 of ($s*) or ($c1 and $c2 and 1 of ($s*)))
}