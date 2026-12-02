rule macos_adload_search_qls_combo {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $string_1  = "_uuid_generate_random"
    $string_2  = "_uuid_unparse"
    $string_3  = "_sysctl"
    $string_4  = "_syslog"
    $string_5  = "_getgrgid"
    $string_6  = "_getpwuid"
    $string_7  = "_SecTransformExecute"
    $string_8  = "_IOServiceMatching"
    $string_9  = "_IOServiceGetMatchingService"
    $string_10 = "BerTagged"
    $string_11 = "berContent"
    $string_12 = "berLengthBytes"
    $string_13 = "IOPlatformUUID"
    $string_14 = "IOPlatformSerialNumber"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 2MB and all of them
}