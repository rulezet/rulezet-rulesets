rule apt_sandworm_caddywiper_and_industroyer2 {
    meta:
        description = "Detects Sandworm (APT44) CaddyWiper and Industroyer2 sabotage binaries"
        author = "Dragon Threat Research HQ"
        reference = "https://www.mandiant.com/resources/blog/apt44-unmasking-sandworm"
        date = "2024-04-17"
        modified = "2026-09-24"
        version = "1.0"
        tlp = "TLP:WHITE"
        mitre_att = "T1485, T1561.002"
        threat_actor = "Sandworm / APT44"

    strings:
                $caddy_drive = "\\\\.\\PhysicalDrive" wide
        $caddy_api1  = "DsRoleGetPrimaryDomainInformation" ascii
        $caddy_api2  = "DeviceIoControl" ascii

                $iec104_1 = "IEC-60870-5-104" ascii wide nocase
        $iec104_2 = "StationAddress" ascii
        $iec104_3 = "APCI" ascii
        $iec104_4 = "ASDU" ascii

                $acid_dev1 = "/dev/mtd" ascii
        $acid_dev2 = "/dev/sda" ascii
        $acid_dev3 = "/dev/mmcblk" ascii

    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and
        (
            ($caddy_drive and 1 of ($caddy_api*)) or
            (2 of ($iec104_*)) or
            (2 of ($acid_dev*))
        )
}