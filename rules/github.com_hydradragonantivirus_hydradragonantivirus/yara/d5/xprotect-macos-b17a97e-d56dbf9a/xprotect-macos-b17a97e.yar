rule XProtect_MACOS_b17a97e {
  meta:
    description = "MACOS.b17a97e"

  strings:
    $s1 = { 89 C1 C1 E9 07 48 69 C9 11 08 04 02 48 C1 E9 20 69 C9 80 3F 00 00 F7 D9 }

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 100KB and all of them
}