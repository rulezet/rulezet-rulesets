rule XProtect_MACOS_SHEEPSWAP_ALLBIDCOMMON {
  meta:
    description = "MACOS.SHEEPSWAP.ALLBIDCOMMON"

  strings:
    $s_1 = "getStateOfSafariExtensionWithIdentifier:completionHandler:"
    $s_2 = "showPreferencesForExtensionWithIdentifier:completionHandler:"
    $s_3 = "_swift"
    $c_1 = { 00 11 22 30 60 29 30 80 01 53 42 54 43 70 10 54 43 70 10 53 42 53 42 53 42 58 44 70 30 60 15 41 }
    $c_2 = { 41 52 41 52 41 52 41 52 41 52 41 52 42 52 42 60 23 43 70 30 53 44 70 10 70 10 60 0F 44 70 08 70 }

  condition:
    BINARYALERT_Macho_PRIVATE and all of ($s_*) and #s_3 > 84 and any of ($c_*) and filesize < 1500KB
}