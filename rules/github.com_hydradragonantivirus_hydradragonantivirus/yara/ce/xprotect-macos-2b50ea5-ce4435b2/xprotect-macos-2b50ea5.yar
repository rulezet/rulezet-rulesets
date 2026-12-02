rule XProtect_MACOS_2b50ea5 {
  meta:
    description = "MACOS.2b50ea5"

  strings:
    $string_1 = "Cannot remove old file"
    $string_2 = "/bin/bash"
    $string_3 = "Version decoded"
    $string_4 = "versionIsOK"
    $string_5 = "sorteedCityList"
    $string_6 = "_updatePath"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 1MB and all of them
}