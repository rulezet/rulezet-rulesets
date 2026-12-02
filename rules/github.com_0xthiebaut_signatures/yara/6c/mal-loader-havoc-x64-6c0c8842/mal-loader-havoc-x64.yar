rule mal_loader_havoc_x64: RELEASED MALWARE LOADER TA0005 T1027 T1027_007 {
    meta:
        id = "4P6Z0kQNZdiDMvT7A21ygW"
        fingerprint = "e734c13b40a026fc382af496be7eeec1a6da1bbf40de28090c854a0500b736cd"
        version = "1.0"
        creation_date = "2023-04-11"
        first_imported = "2023-04-11"
        last_modified = "2023-04-11"
        status = "RELEASED"
        sharing = "TLP:WHITE"
        source = "THIEBAUT.DEV"
        author = "Maxime THIEBAUT (@0xThiebaut)"
        description = "Detects Havoc C2's import hashing algorithm"
        category = "MALWARE"
        malware = "LOADER"
        mitre_att = "T1027.007"
        reference = "https://github.com/HavocFramework/Havoc/blob/1248ff9ecc964325447128ae3ea819f1ad10b790/Teamserver/data/implants/Shellcode/Source/Utils.c"
        hash = "d3ca24a6588c46c60646c9f6f19a916b8e108e20f74d0b721393d972a72b39fc"

    strings:
        $hashing = {
            b8 05 15 00 00              ?? be 11                    48 ff c1                    84 ??                       74 ??                       6b c0 ??                    01 ??                       eb ??                       c3                      }
    condition:
        $hashing
}