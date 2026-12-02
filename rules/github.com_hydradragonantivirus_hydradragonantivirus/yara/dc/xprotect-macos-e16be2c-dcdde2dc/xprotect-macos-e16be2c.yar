rule XProtect_MACOS_e16be2c {
  meta:
    description = "MACOS.e16be2c"

  strings:
    $a = { 80 7d ?? 00 b8 ?? ?? ?? ?? b9 ?? ?? ?? ?? 0f 45 c1 (e9 | eb) ?? ?? ?? ?? }
    $b = "SafariExtensionHandler"
    $c = "sysctl"
    $d = "IOServiceGetMatchingService"

  condition:
    filesize < 500KB and BINARYALERT_Macho_PRIVATE and all of them
}