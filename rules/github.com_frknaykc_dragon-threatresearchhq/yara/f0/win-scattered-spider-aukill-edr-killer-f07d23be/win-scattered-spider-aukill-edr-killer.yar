rule win_scattered_spider_aukill_edr_killer {
    meta:
        description = "Detects AuKill and TermiBlip Bring-Your-Own-Vulnerable-Driver (BYOVD) EDR termination utilities deployed by Scattered Spider"
        author = "Dragon Threat Research HQ"
        reference = "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a"
        date = "2023-11-16"
        modified = "2026-09-24"
        version = "1.0"
        tlp = "TLP:WHITE"
        mitre_att = "T1068, T1562.001"
        threat_actor = "Scattered Spider / UNC3944"

    strings:
                $driver1 = "procexp.sys" ascii wide nocase
        $driver2 = "kprocesshacker.sys" ascii wide nocase
        $driver3 = "gdrv.sys" ascii wide nocase

                $edr1 = "CSFalconService.exe" ascii wide nocase
        $edr2 = "SentinelAgent.exe" ascii wide nocase
        $edr3 = "MsSense.exe" ascii wide nocase
        $edr4 = "CBRender.exe" ascii wide nocase

                $ioctl1 = "\\\\.\\PROCEXP" ascii wide
        $ioctl2 = "\\\\.\\KProcessHacker" ascii wide

    condition:
        uint16(0) == 0x5A4D and         (
            (1 of ($driver*) and 2 of ($edr*)) or
            (1 of ($ioctl*) and 1 of ($edr*))
        )
}