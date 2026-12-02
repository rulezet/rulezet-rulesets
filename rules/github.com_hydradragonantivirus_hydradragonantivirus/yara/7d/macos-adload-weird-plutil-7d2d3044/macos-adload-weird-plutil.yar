rule macos_adload_weird_plutil {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $weird_plutil = "================== PlUtil - runAppleScript error result: "

  condition:
    BINARYALERT_Macho_PRIVATE and any of them
}