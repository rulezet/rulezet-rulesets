rule APT_HoneyMyte_CoolClient_Kernel_Rootkit_msagent {
    meta:
        description = "Detects HoneyMyte CoolClient kernel-mode rootkit driver msagent.sys"
        author = "Dragon-ThreatResearchHQ"
        reference = "https://securelist.com/honeymyte-coolclient-driver-rootkit/121028/"
        threat_actor = "HoneyMyte / RedDelta / Mustang Panda"
        malware_family = "CoolClient / msagent"
        date = "2026-08-14"
        hash1 = "2d7c8780e97409770a9d4f31c66c9d63"
        hash2 = "9460E150E1981D5C165043520C5C12FE"
    strings:
                $pdb = "FTool.pdb" ascii
        $pdb_path = "E:\\work\\南京实验室\\2024项目\\张雪杰云南m\\研发\\FTool" wide ascii

                $reg1 = "SYSTEM\\RNG" wide ascii
        $reg2 = "Hid_State" wide ascii
        $reg3 = "Wid_H1deF5Dirs" wide ascii
        $reg4 = "Wid_H1deF5Files" wide ascii
        $reg5 = "Wid_H1deRegKeys" wide ascii
        $reg6 = "Wid_H1deRegValues" wide ascii
        $reg7 = "Hid_IgnoredImages" wide ascii
        $reg8 = "Hid_ProtectedImages" wide ascii

                $dev = "\\Device\\msagent" wide ascii
        $nsi = "\\Driver\\Nsiproxy" wide ascii

                $signer = "Nanjing Ranyi Technology Co., Ltd." wide ascii
    condition:
        uint16(0) == 0x5A4D and (
            $pdb_path or
            ($pdb and 3 of ($reg*)) or
            ($signer and 2 of ($reg*)) or
            ($nsi and $dev and 2 of ($reg*)) or
            5 of ($reg*)
        )
}