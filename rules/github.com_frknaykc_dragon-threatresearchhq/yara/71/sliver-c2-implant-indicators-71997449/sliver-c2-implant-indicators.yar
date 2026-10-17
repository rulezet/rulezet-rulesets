rule sliver_c2_implant_indicators {
    meta:
        description = "Detects BishopFox Sliver C2 implants (PE, ELF, Mach-O) via Go package paths and protocol artifacts"
        author = "Dragon Threat Research HQ"
        reference = "https://github.com/BishopFox/sliver"
        date = "2023-01-20"
        modified = "2026-09-24"
        version = "1.0"
        tlp = "TLP:WHITE"
        mitre_att = "T1071, T1573"

    strings:
                $pb1 = "sliverpb.Envelope" ascii
        $pb2 = "sliverpb.Register" ascii
        $pb3 = "sliverpb.Beacon" ascii
        $pb4 = "sliverpb.Pivot" ascii

                $pkg1 = "github.com/bishopfox/sliver" ascii
        $pkg2 = "sliver/implant/src" ascii
        $pkg3 = "sliver/implant/src/spawndll" ascii
        $pkg4 = "sliver/implant/src/crypto" ascii

                $proto1 = "sliver-mtls" ascii
        $proto2 = "sliver-wireguard" ascii
        $proto3 = "sliver-namedpipe" ascii

    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F or uint32(0) == 0xFEEDFACF or uint32(0) == 0xCFFAEDFE) and
        (
            2 of ($pb*) or
            2 of ($pkg*) or
            1 of ($proto*) or
            (1 of ($pb*) and 1 of ($pkg*))
        )
}