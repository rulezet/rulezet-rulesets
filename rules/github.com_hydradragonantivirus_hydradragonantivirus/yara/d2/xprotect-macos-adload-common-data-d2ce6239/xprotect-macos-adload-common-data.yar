rule xprotect_macos_adload_common_data {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $common_data = { 34 0c be 0f 00 7b 08 b6 }

  condition:
    BINARYALERT_Macho_PRIVATE and all of them
}