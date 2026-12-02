rule Carbonato_Docker_Worm_Script
{
    meta:
        description = "Carbonato worm or entry script: privileged host-mount container through the Docker API and nsenter into the host"
        author = "ThreatDefence"
        date = "2026-11-21"
        reference = "https://www.threatdown.com/blog/carbonato/"
        confidence = "high"
    strings:
        $api = ":2375/containers/create" ascii
        $n1 = "netns-probe" ascii
        $n2 = "net-setup" ascii
        $img = "system/resolved" ascii
        $ns = "nsenter -t 1 -m -u -n -i" ascii
        $ns2 = "\"nsenter\",\"-t\",\"1\"" ascii
        $bind = "/:/host" ascii
        $gh = "/opt/gh0st/" ascii
    condition:
        filesize < 2MB and (($api and ($bind or $ns or $ns2) and 1 of ($n1, $n2, $img)) or ($gh and 1 of ($n1, $n2, $img, $ns, $ns2)))
}