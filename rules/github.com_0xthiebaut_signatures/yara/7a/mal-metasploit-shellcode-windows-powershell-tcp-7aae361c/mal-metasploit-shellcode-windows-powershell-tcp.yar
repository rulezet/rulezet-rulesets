rule mal_metasploit_shellcode_windows_powershell_tcp: RELEASED MALWARE BACKDOOR TA0011 T1095 {
    meta:
        id = "6an4dnzmZYlWYU4nyMMJoM"
        fingerprint = "fc43b130e92407e09022ba96e76ce9b34266af67bef678a12eda739b7895487a"
        version = "1.0"
        creation_date = "2021-09-02"
        first_imported = "2023-02-23"
        last_modified = "2023-02-23"
        status = "RELEASED"
        sharing = "TLP:WHITE"
        source = "THIEBAUT.DEV"
        author = "Maxime THIEBAUT (@0xThiebaut)"
        description = "Detects Metasploit import-hashes from the windows/powershell_bind_tcp and windows/powershell_reverse_tcp payloads"
        category = "MALWARE"
        malware = "BACKDOOR"
        mitre_att = "T1095"
        reference = "https://blog.nviso.eu/2021/09/02/anatomy-and-disruption-of-metasploit-shellcode/"
        hash = "e26603ef85151596b0faf5ab7dc82ae655d37ec8aef204b329553cf5bc5b730b"
        hash = "9e017c8a6e0078f06dfb898721f3ef7c49f797bc8e2073ff338407dbb5a92297"

    strings:
        $imphashes      = {
                            31 8b 6f 87                             [01-20]
                            f0 b5 a2 56                             [01-20]
                            a6 95 bd 9d                             [10-30]
                            47 13 72 6f                           }
    condition:
        all of them
}