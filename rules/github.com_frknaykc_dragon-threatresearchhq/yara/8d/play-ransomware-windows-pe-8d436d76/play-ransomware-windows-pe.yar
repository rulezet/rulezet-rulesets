rule Play_Ransomware_Windows_PE {
    meta:
        description = "Detects Play Ransomware Windows PE locker binaries"
        author = "Dragon-ThreatResearchHQ"
        date = "2024-05-18"
        last_modified = "2026-03-01"
        severity = "Critical"
        mitre_technique = "T1486"

    strings:
                $str1 = "pleasereadthis@onionmail.org" ascii nocase
        $str2 = "playcrypt@airmail.cc" ascii nocase
        $str3 = "Readme.txt" ascii wide
        $str4 = ".play" ascii wide

                $note1 = "All your files have been encrypted!" ascii
        $note2 = "Your personal id:" ascii
        $note3 = "Do not rename or modify encrypted files" ascii

                $cmd1 = "-pass" ascii wide
        $cmd2 = "-path" ascii wide
        $cmd3 = "-share" ascii wide

                $tail = { 50 4C 41 59 } 
    condition:
        uint16(0) == 0x5A4D and
        (
            2 of ($str*) or
            2 of ($note*) or
            (1 of ($str*) and 2 of ($cmd*)) or
            ($tail and (1 of ($str*) or 1 of ($note*)))
        )
}