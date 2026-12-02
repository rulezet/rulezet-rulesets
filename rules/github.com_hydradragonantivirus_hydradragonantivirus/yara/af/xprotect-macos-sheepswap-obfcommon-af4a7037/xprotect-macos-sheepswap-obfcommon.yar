rule XProtect_MACOS_SHEEPSWAP_OBFCOMMON {
  meta:
    description = "MACOS.SHEEPSWAP.OBFCOMMON"

  strings:
    $a1 = { 60 10 10 10 80 01 10 40 10 10 10 10 10 10 10 10 }
    $a2 = { 48 8D 7D C8 48 89 CE 48 89 C2 E8 78 13 00 00 0F }
    $a3 = { 47 8A 27 26 33 33 FC A0 74 BC AF EB 41 AD 86 C9 }
    $a4 = { 10 48 85 C1 0F 84 7F 01 00 00 48 FF C8 48 21 C2 }
    $b  = "SafariExtensionHandler"

  condition:
    BINARYALERT_Macho_PRIVATE and 2 of ($a*) and $b
}