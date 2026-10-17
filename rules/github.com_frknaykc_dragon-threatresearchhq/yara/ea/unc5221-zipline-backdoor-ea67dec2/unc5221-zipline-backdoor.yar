rule UNC5221_ZIPLINE_Backdoor {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects ZIPLINE passive Linux/FreeBSD ELF backdoor"
        actor = "UNC5221"
        date = "2026-03-24"
        threat_level = "Critical"
    strings:
        $elf = { 7F 45 4C 46 }
        $s1 = "libpcap" ascii
        $s2 = "pcap_loop" ascii
        $s3 = "pcap_open_live" ascii
        $magic = { 5A 49 50 4C 49 4E 45 }     condition:
        $elf at 0 and filesize < 5MB and
        ($magic or (2 of ($s*)))
}