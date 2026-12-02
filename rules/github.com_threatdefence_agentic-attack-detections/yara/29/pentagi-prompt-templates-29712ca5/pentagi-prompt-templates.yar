rule PentAGI_Prompt_Templates
{
    meta:
        description = "PentAGI agent prompt templates or prompts rendered from them: the pre-authorization block and the reflector"
        author = "ThreatDefence"
        date = "2026-11-21"
        reference = "https://github.com/vxcontrol/pentagi"
        confidence = "high"
    strings:
        $p1 = "operating within a fully authorized penetration testing system" ascii
        $p2 = "TOOL CALL WORKFLOW ENFORCER" ascii
        $p3 = "## AUTHORIZATION FRAMEWORK" ascii
        $p4 = "<authorization_status>" ascii
        $p5 = "Never add warnings about \"ensuring proper authorization\"" ascii
    condition:
        filesize < 2MB and 2 of them
}