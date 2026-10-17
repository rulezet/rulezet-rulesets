rule BlackBasta_ESXi_ELF_Locker {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects Black Basta Linux ELF ransomware targeting VMware ESXi datastores"
        date = "2026-03-24"
        threat_level = "Critical"
    strings:
        $elf = { 7F 45 4C 46 }
        $cmd1 = "vim-cmd vmsvc/getallvms" ascii
        $cmd2 = "vim-cmd vmsvc/power.off" ascii
        $cmd3 = "esxcli vm process kill" ascii
        $ext = ".vmdk" ascii
        $note = "readme.txt" ascii
    condition:
        $elf at 0 and filesize < 12MB and
        (2 of ($cmd*)) and
        $ext and $note
}