rule FIN7_DICELOADER_Backdoor {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects DICELOADER (Lizar) reflective loader and in-memory backdoor"
        actor = "FIN7 / ELBRUS"
        date = "2026-03-24"
        reference = "https://www.mandiant.com/resources/blog/evolution-of-fin7"
        threat_level = "Critical"
    strings:
                $unpacker = { 48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 20 48 8B F9 }
        $xor_loop = { 8A 04 0B 32 04 0A 88 04 0B 48 FF C1 48 3B CA 72 F0 }
        $str1 = "gate.php?action=" ascii
        $str2 = "X-Session-ID:" ascii
        $str3 = "ms_test_" wide
    condition:
        (uint16(0) == 0x5A4D or uint16(0) == 0x9090) and filesize < 5MB and ($unpacker or $xor_loop) and (2 of ($str*))
}