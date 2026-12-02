rule macos_adload_calypso_obfuscation {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $obf_code = {
      55 48 89 e5 41 57 41 56
      41 55 41 54 53 50 49 89
      ff 48 8b 17 4c 8b 67 08
      49 29 d4 4c 89 e0 48 ff
      c0 0f 88 ?? ?? ?? ?? 49
      8b 5f 10 48 29 d3 48 ??
      ?? ?? ?? ?? ?? ?? ?? ??
      48 39 cb 77 ?? 48 01 db
      48 39 c3 48 0f 42 d8 48
      85 db 75 ?? 31 db 45 31
      ed eb ?? 48 ?? ?? ?? ??
      ?? ?? ?? ?? ?? 48 89 df
      49 89 d6 49 89 f5 e8 ??
      ?? ?? ?? 4c 89 ee 4c 89
      f2 49 89 c5 4c 01 eb 8a
      06 4f 8d 74 25 01 41 88
      46 ff 4d 85 e4 7e ?? 4c
      89 ef 48 89 55 d0 48 8b
      75 d0 4c 89 e2 e8 ?? ??
      ?? ?? 48 8b 55 d0 4d 89
      2f 4d 89 77 08 49 89 5f
      10 48 85 d2 74 ?? 48 89
      d7 48 83 c4 08 5b 41 5c
      41 5d 41 5e 41 5f 5d e9
      ?? ?? ?? ?? 48 83 c4 08
      5b 41 5c 41 5d 41 5e 41
      5f 5d c3 4c 89 ff
    }
    $s_unique = "VIDTEX_STR"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 5MB and all of them
}