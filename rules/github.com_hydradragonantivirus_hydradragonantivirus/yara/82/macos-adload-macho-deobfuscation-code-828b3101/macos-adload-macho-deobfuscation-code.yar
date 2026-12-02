rule macos_adload_macho_deobfuscation_code {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $code = {
      42 30 4C 30 FF
      8D 51 29
      81 F9 D5 00 00 00
      41 0F 4F D4
      42 30 14 30
      8D 4A 29
      81 FA D5 00 00 00
      41 0F 4F CC
      48 83 C0 02
      48 3D 01 74 05 00
      75
    }

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 600KB and $code
}