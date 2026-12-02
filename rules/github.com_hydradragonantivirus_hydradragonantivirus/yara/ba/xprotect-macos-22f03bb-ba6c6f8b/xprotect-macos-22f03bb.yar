rule XProtect_MACOS_22f03bb {
  meta:
    description = "MACOS.22f03bb"

  strings:
    $a1 = "crypto_2 load"
    $a2 = "hookCommon"
    $a3 = "myOCLog:"
    $a4 = "runShellWithCommand:completeBlock"

  condition:
    BINARYALERT_Macho_PRIVATE and (all of ($a*)) and filesize < 2MB
}