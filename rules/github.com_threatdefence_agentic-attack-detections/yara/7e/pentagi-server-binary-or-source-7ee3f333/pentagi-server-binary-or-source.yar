rule PentAGI_Server_Binary_Or_Source
{
    meta:
        description = "PentAGI server binary or source: worker container naming, update endpoint, Swagger title"
        author = "ThreatDefence"
        date = "2026-11-21"
        reference = "https://github.com/vxcontrol/pentagi"
        confidence = "high"
    strings:
        $a1 = "pentagi-terminal-" ascii
        $a2 = "/api/v1/proxy/updates/pentagi/check" ascii
        $a3 = "PentAGI Swagger API" ascii
        $a4 = "pentagi_updates_check" ascii
        $a5 = "DOCKER_DEFAULT_IMAGE_FOR_PENTEST" ascii
        $a6 = "vxcontrol/kali-linux" ascii
    condition:
        filesize < 200MB and 2 of them
}