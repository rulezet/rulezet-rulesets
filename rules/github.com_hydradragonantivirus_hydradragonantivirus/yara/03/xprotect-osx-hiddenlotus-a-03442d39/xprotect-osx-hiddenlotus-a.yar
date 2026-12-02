rule XProtect_OSX_HiddenLotus_A {
  meta:
    description = "OSX.HiddenLotus.A"

  strings:
    $a1 = { 00 2F 00 25 6C 64 00 00 00 00 00 00 00 00 00 00 00 }
    $a2 = { 00 72 62 00 00 20 26 00 00 00 00 00 00 00 }
    $a3 = { 00 25 64 00 20 32 3E 26 31 00 72 00 0D 0A 00 00 }
    $a4 = { 00 25 30 32 78 00 00 00 00 00 00 00 }
    $a5 = { 00 3D 00 3B 00 00 00 }

  condition:
    BINARYALERT_Macho_PRIVATE and all of ($a*) and filesize < 180000
}