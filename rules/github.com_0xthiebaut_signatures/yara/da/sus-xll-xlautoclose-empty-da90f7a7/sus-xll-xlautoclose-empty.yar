import "pe"
rule sus_xll_xlAutoClose_empty: TESTING SUSPICIOUS TA0003 T1137 T1137_006 {
    meta:
        id = "6of2wrJksv1WZcHOthgatn"
        fingerprint = "819b0f27d9d0ebdf486646a0d9e71e1cb12c4c3691094d8633e0c93a07cbc24b"
        version = "1.0"
        creation_date = "2023-05-13"
        first_imported = "2023-05-13"
        last_modified = "2023-05-13"
        status = "TESTING"
        sharing = "TLP:WHITE"
        source = "THIEBAUT.DEV"
        author = "Maxime THIEBAUT (@0xThiebaut)"
        description = "Detects an Excel XLL file exporting the optional xlAutoClose as an empty function"
        category = "INFO"
        mitre_att = "T1137.006"
        reference = "https://learn.microsoft.com/en-us/office/client-developer/excel/xlautoclose"

    condition:
        pe.exports("xlAutoClose")
        and (
            uint8(pe.export_details[pe.exports_index("xlAutoClose")].offset) == 0xC3              or (
                uint16(pe.export_details[pe.exports_index("xlAutoClose")].offset) == 0xC033                     and uint8(pe.export_details[pe.exports_index("xlAutoClose")].offset+2) == 0xC3              )
        )
}