rule UNC5221_WIREFIRE_Webshell {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects WIREFIRE Python web shell planted in Ivanti d_admin.py component"
        actor = "UNC5221 / UTA0178"
        date = "2026-03-24"
        reference = "https://www.mandiant.com/resources/blog/suspected-apt-targets-ivanti-zero-day"
        threat_level = "Critical"
    strings:
        $p1 = "import base64" ascii
        $p2 = "import zlib" ascii
        $p3 = "exec(zlib.decompress(base64.b64decode(" ascii
        $target = "d_admin.py" ascii nocase
    condition:
        filesize < 50KB and
        ($p1 and $p2 and $p3) or
        ($target and $p3)
}