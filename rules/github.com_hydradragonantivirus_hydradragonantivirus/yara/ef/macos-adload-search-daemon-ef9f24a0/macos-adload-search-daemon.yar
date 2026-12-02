rule macos_adload_search_daemon {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $string_1  = "_uuid_generate_random"
    $string_2  = "_uuid_unparse"
    $string_3  = "_sysctl"
    $string_4  = "_syslog"
    $string_5  = "_getxattr"
    $string_6  = "_getgrgid"
    $string_7  = "_getpwuid"
    $string_8  = "_SecTransformExecute"
    $string_9  = "_IOServiceMatching"
    $string_10 = "_IOServiceGetMatchingServices"
    $string_11 = "BerTagged"
    $string_12 = "berContent"
    $string_13 = "berLengthBytes"
    $string_14 = "IOPlatformUUID"
    $string_15 = "IOEthernetInterface"
    $string_16 = "IOPlatformSerialNumber"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 2MB and all of them
}