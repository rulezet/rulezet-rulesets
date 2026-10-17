rule Play_Ransomware_Linux_ESXi {
    meta:
        description = "Detects Play Ransomware Linux ELF targeting VMware ESXi"
        author = "Dragon-ThreatResearchHQ"
        date = "2024-07-22"
        last_modified = "2026-03-01"
        severity = "Critical"
        mitre_technique = "T1486"

    strings:
                $cmd1 = "esxcli vm process list" ascii
        $cmd2 = "esxcli vm process kill --type=force" ascii
        $vol1 = "/vmfs/volumes" ascii

                $ext1 = ".vmdk" ascii
        $ext2 = ".vmx" ascii
        $ext3 = ".vmsn" ascii
        $ext4 = ".play" ascii

                $note1 = "pleasereadthis@onionmail.org" ascii
        $note2 = "PLAY" ascii

    condition:
        uint32(0) == 0x464C457F and         (
            (1 of ($cmd*) and 2 of ($ext*)) or
            ($vol1 and 2 of ($ext*) and 1 of ($note*))
        )
}