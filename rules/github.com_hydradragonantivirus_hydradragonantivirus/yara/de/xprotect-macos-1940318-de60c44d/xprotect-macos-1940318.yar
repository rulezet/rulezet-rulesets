rule XProtect_MACOS_1940318 {
  meta:
    description = "MACOS.1940318"

  strings:
    $a = { 42 30 4C 30 FF 8D 51 29 81 F9 D5 00 00 00 41 0F 4F D4 42 30 14 30 8D 4A 29 81 FA D5 00 00 00 41 0F 4F CC 48 83 C0 02 48 3D 01 74 05 00 75 }

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 600KB and $a
}