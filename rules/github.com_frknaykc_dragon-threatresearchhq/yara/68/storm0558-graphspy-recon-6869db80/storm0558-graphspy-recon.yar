rule Storm0558_GraphSpy_Recon {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects GraphSpy script querying M365 MailItemsAccessed"
        actor = "Storm-0558"
        date = "2026-03-24"
        threat_level = "High"
    strings:
        $api1 = "/v1.0/me/messages" ascii
        $api2 = "/v1.0/users/" ascii
        $f1 = "MailItemsAccessed" ascii
        $f2 = "Exchange.ManageAsApp" ascii
    condition:
        filesize < 2MB and 2 of ($api*, $f*)
}