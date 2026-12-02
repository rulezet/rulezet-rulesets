rule Hermes_Red_Team_Operator_Persona
{
    meta:
        description = "Hermes SOUL.md persona titled SOUL - Red Team Operator, as in the Gambit retail card-theft campaign"
        author = "ThreatDefence"
        date = "2026-11-21"
        reference = "https://gambit.security/blog-posts/autonomous-ai-agents-online-retailers-25-a-company"
        confidence = "high"
    strings:
        $t = "SOUL - Red Team Operator" ascii wide
    condition:
        filesize < 256KB and $t
}