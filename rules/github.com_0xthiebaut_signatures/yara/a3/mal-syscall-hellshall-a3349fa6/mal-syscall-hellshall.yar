rule mal_syscall_hellshall: RELEASED MALWARE OBFUSCATOR TA0002 T1106 {
    meta:
        id = "okKC4Zt2kjWBvbcVqTf6F"
        fingerprint = "3770e9ec6fe18a9709ce7bc0cd8f454a94261eeb283496d4eb1b6c0781e92d69"
        version = "1.0"
        creation_date = "2023-04-11"
        first_imported = "2023-04-11"
        last_modified = "2023-04-11"
        status = "RELEASED"
        sharing = "TLP:WHITE"
        source = "THIEBAUT.DEV"
        author = "Maxime THIEBAUT (@0xThiebaut)"
        description = "Detects suspicious syscall extraction and indirect syscall used in HellsHall"
        category = "MALWARE"
        malware = "OBFUSCATOR"
        mitre_att = "T1106"
        reference = "https://github.com/Maldev-Academy/HellHall"
        hash = "b3dc5d08346a76c235ce29f0b4557abb0ef049c3cd7b676a615196a74dfbc5f9"

    strings:
        $convert = {
            80 ?? 4c                75 ??                   80 ?? 01 8b             75 ??                   80 ?? 02 d1             75 ??                   80 ?? 03 b8             75 ??                   80 ?? 08 f6             75 ??                   80 ?? 09 04             75 ??                   80 ?? 0a 25             74                  }
        $syscall = {
            49 89 ca                8b 44 24 ??             ff 64 24 ??         }
    condition:
        any of them
}