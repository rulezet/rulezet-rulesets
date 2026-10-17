rule APT_Lyceum_HOLLOWGRAPH_NativeAOT {
    meta:
        description = "Detects Lyceum HOLLOWGRAPH NativeAOT compiled implant abusing Microsoft Graph API"
        author = "Dragon-ThreatResearchHQ"
        reference = "https://www.group-ib.com/blog/hollowgraph-microsoft-365/"
        threat_actor = "Lyceum / Hexane"
        malware_family = "HOLLOWGRAPH"
        date = "2026-09-24"
        hash1 = "75e51774b8f79e5f256eaae639635f911b3e744d4774fd6068dd980255621509"
        hash2 = "f3f3006f8304788251b153d53b305322b8acab0c66ec816b8d9f101bcc851da3"
        hash3 = "b3d0f6e4e3be395fd7cf9e8101c89963d77216578cbb117a6ac9bc3564485eff"
    strings:
                $cmd_syntax1 = "_;;_" wide ascii
        $cmd_syntax2 = "_,_" wide ascii

                $graph1 = "calendarView" wide ascii
        $graph2 = "Event ID: " wide ascii
        $graph3 = "2050-05-13" wide ascii
        $graph4 = "File" wide ascii
        $graph5 = "logAzure.txt" wide ascii

                $dns_c2 = "cloudlanecdn.com" wide ascii
    condition:
        uint16(0) == 0x5A4D and (
            $dns_c2 or
            ($graph5 and ($graph1 or $graph3)) or
            ($cmd_syntax1 and $cmd_syntax2 and ($graph2 or $graph3)) or
            4 of ($graph*)
        )
}