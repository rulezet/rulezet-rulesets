rule Strix_Sandbox_Entrypoint
{
    meta:
        description = "Entrypoint of the Strix sandbox container: Caido proxy with guest access and system-wide proxy settings"
        author = "ThreatDefence"
        date = "2026-11-21"
        reference = "https://github.com/usestrix/strix/blob/main/containers/docker-entrypoint.sh"
        confidence = "high"
    strings:
        $c = "caido-cli --listen 0.0.0.0:${CAIDO_PORT}" ascii
        $g = "--allow-guests" ascii
        $p = "CAIDO_PORT=48080" ascii
        $s = "STRIX_HOST_UID" ascii
    condition:
        filesize < 256KB and $c and $g and ($p or $s)
}