rule XProtect_MACOS_3ea93d1 {
  meta:
    description = "MACOS.3ea93d1"

  strings:
    $a1 = "_chmod"
    $a2 = "___error"

    $b1 = { BE FF 01 00 00 48 ?? ?? E8 ?? 2B 00 00 E8 ?? ?? 00 00 83 38 02 75 ?? 81 ?? CF FA ED FE }
    $b2 = { BA 00 10 00 00 31 C9 48 BF 00 00 00 00 01 00 00 00 48 ?? ?? D0 E8 ?? ?? FF FF 4C 8B 75 }

    $c1 = { 30 ?? ?? 83 C0 ?? 3D FE 00 00 00 0F 4F C1 48 FF C7 48 39 FE 75 EA }
    $c2 = { 80 ?? ?? ?? 48 FF C0 48 39 C6 75 ?? 8B ?? ?? ?? 00 00 83 ?? ?? }
    $c3 = { BE 19 00 00 00 BA 72 6F 6D 4D E8 ?? FE FF FF }

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 1MB and all of ($a*) and all of ($b*) and any of ($c*)
}