rule UNC5221_WARPWIRE_Harvester {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects WARPWIRE JavaScript credential harvester in Ivanti login templates"
        actor = "UNC5221 / UTA0178"
        date = "2026-03-24"
        threat_level = "Critical"
    strings:
        $s1 = "document.getElementById(\"username\")" ascii
        $s2 = "document.getElementById(\"password\")" ascii
        $s3 = "XMLHttpRequest" ascii
        $s4 = "window.btoa" ascii
        $post = ".open(\"POST\"" ascii
    condition:
        filesize < 100KB and
        ($s1 and $s2 and $s3 and $s4 and $post)
}