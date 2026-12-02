rule PentAGI_Agent_Command_Wrapper
{
    meta:
        description = "PentAGI's shell wrapper for agent commands, in a script, a process dump or a container log"
        author = "ThreatDefence"
        date = "2026-11-21"
        reference = "https://github.com/vxcontrol/pentagi"
        confidence = "high"
    strings:
        $w1 = "trap \"\" HUP; read -r adj 2>/dev/null </proc/self/oom_score_adj" ascii
        $w2 = "echo $((adj + 1)) 2>/dev/null >/proc/self/oom_score_adj; exec sh -c \"$0\"" ascii
    condition:
        any of them
}