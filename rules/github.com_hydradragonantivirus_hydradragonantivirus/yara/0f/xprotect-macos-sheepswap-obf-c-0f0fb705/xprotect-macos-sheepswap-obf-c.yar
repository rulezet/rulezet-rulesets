rule XProtect_MACOS_SHEEPSWAP_OBF_C {
  meta:
    description = "MACOS.SHEEPSWAP.OBF.C"

  strings:
    $a1 = "QzRJZnw"
    $a2 = "aproTEXT"
    $a3 = "NjI5FnJ"
    $a4 = "R0ZBbXY"
    $a5 = "upxTEXT"
    $a6 = "R0FNbX0"

    $b1 = {
      75 ?? 8b 1e 48 83 ee fc
      11 db 8a 16 73 ?? 83 e8
      03 72 ?? c1 e0 08 0f b6
      d2 09 d0 48 ff c6 83 ??
      ?? 0f 84 ?? ?? ?? ?? 48
      63 e8 8d 41 01 41 ff d3
    }

  condition:
    BINARYALERT_Macho_PRIVATE and (any of ($a*) and $b1) and for any of ($a*): ($ at 0xb0) and filesize > 30KB and filesize < 100KB
}