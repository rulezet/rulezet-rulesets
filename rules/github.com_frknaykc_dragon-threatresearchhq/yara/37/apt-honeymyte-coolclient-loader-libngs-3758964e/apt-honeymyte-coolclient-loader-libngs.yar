rule APT_HoneyMyte_CoolClient_Loader_libngs {
    meta:
        description = "Detects HoneyMyte CoolClient stage-1 loader libngs.dll abused via Sangfor sideloading"
        author = "Dragon-ThreatResearchHQ"
        reference = "https://securelist.com/honeymyte-coolclient-driver-rootkit/121028/"
        threat_actor = "HoneyMyte / RedDelta / Mustang Panda"
        malware_family = "CoolClient"
        date = "2026-08-14"
        hash1 = "9717F005C5FB98E08D2AD983D88F94EE"
        hash2 = "F518D8E5FE70D9090F6280C68A95998F"
    strings:
        $payload1 = "loadcert.ini" wide ascii
        $payload2 = "cert.ini" wide ascii
        $payload3 = "time.ini" wide ascii
        $svc_name = "media_updaten" wide ascii
        $run_key = "goopdate" wide ascii
        $dev_open = "\\\\.\\msagent" wide ascii
        $rpc_guid = "201ef99a-7fa0-444c-9399-19ba84f12a1a" ascii
    condition:
        uint16(0) == 0x5A4D and (
            3 of them or
            ($payload1 and ($dev_open or $rpc_guid or $svc_name))
        )
}