rule RansomHub_ESXi_ELF_Locker {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects RansomHub Linux ELF ransomware targeting VMware ESXi datastores"
        date = "2026-03-24"
        threat_level = "Critical"
    strings:
        $elf = { 7F 45 4C 46 }
        $cmd1 = "esxcli vm process kill" ascii
        $cmd2 = "vim-cmd vmsvc/power.off" ascii
        $cmd3 = "vim-cmd vmsvc/getallvms" ascii
        $ext1 = ".vmdk" ascii
        $ext2 = ".vmx" ascii
        $ext3 = ".nvram" ascii
    condition:
        $elf at 0 and filesize < 12MB and
        (2 of ($cmd*)) and
        (2 of ($ext*))
}