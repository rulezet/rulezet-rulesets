rule PANOS_Upstream_Python_Backdoor {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects Upstream Python backdoor and .pth persistence hook on PAN-OS"
        campaign = "Operation MidnightEclipse / UTA0218"
        date = "2026-03-24"
        reference = "https://www.volexity.com/blog/2024/04/12/zero-day-exploitation-of-unauthenticated-remote-code-execution-vulnerability-in-palo-alto-networks-pan-os-cve-2024-3400/"
        threat_level = "Critical"
    strings:
        $p1 = "import base64" ascii
        $p2 = "import subprocess" ascii
        $p3 = "threading.Thread" ascii
        $p4 = "socket.socket" ascii
        $hook = "system.pth" ascii nocase
        $pth_import = "import sys; exec(" ascii
    condition:
        filesize < 200KB and
        ($pth_import or (2 of ($p*))) and
        ($hook or $p2)
}