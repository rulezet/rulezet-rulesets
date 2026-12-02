rule macos_adload_e {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $string_1 = "\x00_uuid_generate_random\x00"
    $string_2 = "\x00_system\x00"
    $string_3 = "\x00_syslog\x00"
    $string_4 = "\x00_SecKeyGenerateSymmetric\x00"
    $string_5 = "application/x-www-form-urlencoded"
    $string_6 = "berContents"
    $string_7 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    $string_8 = "BerTaggedData"
    $string_9 = "getSystemVer"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 500KB and all of them
}