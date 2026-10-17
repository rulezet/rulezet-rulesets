rule APT29_MagicWeb_ADFS_Hook {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects modified Microsoft.IdentityServer.Diagnostics.dll used in MagicWeb Golden SAML abuse"
        actor = "APT29 / NOBELIUM"
        date = "2026-03-24"
        reference = "https://www.microsoft.com/security/blog/2022/08/24/magicweb-nobeliums-post-compromise-trick-for-persistent-access/"
        threat_level = "Critical"
    strings:
        $s1 = "Microsoft.IdentityServer.Diagnostics" wide
        $s2 = "X509Certificate2" ascii
        $s3 = "GetClaimsProviderTrusts" ascii
        $s4 = "CustomClaimsProvider" ascii
        $dbg = "MagicWeb" ascii nocase
    condition:
        uint16(0) == 0x5A4D and filesize < 10MB and ($s1 and $s2 and ($s3 or $s4 or $dbg))
}