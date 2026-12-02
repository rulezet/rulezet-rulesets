rule macos_adload_d {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $string_1 = "@_inflateInit2_\x00"
    $string_2 = { 31 2E 32 2E 31 31 00 77 62 00 72 62 00 72 2B 62 00 69 6E 74 65 67 65 72 00 73 74 72 69 6E 67 00 64 61 74 61 00 72 65 61 6C 00 64 61 74 65 00 66 61 6C 73 65 00 74 72 75 65 00 61 72 72 61 79 00 64 69 63 74 00 6B 65 79 00 70 6C 69 73 74 00 62 70 6C 69 73 74 30 30 }
    $string_3 = "_uuid_unparse\x00"
    $string_4 = "_IOServiceGetMatchingService\x00"
    $string_5 = "regex_error"
    $string_6 = "IOMACAddress"
    $string_7 = "IOPlatformSerialNumber"
    $string_8 = "IOEthernetInterface"
    $string_9 = "BerTagged"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 20MB and 8 of them
}