rule macos_biter_dropper: adware {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $import1 = "\x00_chmod\x00"
    $import2 = "\x00___error\x00"

    $constant_bytes1 = { BE FF 01 00 00 48 ?? ?? E8 ?? 2B 00 00 E8 ?? ?? 00 00 83 38 02 75 ?? 81 ?? CF FA ED FE }

    $constant_bytes2 = { BA 00 10 00 00 31 C9 48 BF 00 00 00 00 01 00 00 00 48 ?? ?? D0 E8 ?? ?? FF FF 4C 8B 75 }

    $variable_bytes1 = { 30 ?? ?? 83 C0 ?? 3D FE 00 00 00 0F 4F C1 48 FF C7 48 39 FE 75 EA }

    $variable_bytes2 = { 80 ?? ?? ?? 48 FF C0 48 39 C6 75 ?? 8B ?? ?? ?? 00 00 83 ?? ?? }

    $variable_bytes3 = { BE 19 00 00 00 BA 72 6F 6D 4D E8 ?? FE FF FF }

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 1MB and all of ($import*) and all of ($constant_bytes*) and any of ($variable_bytes*)
}