rule XProtect_MACOS_e4644f7 {
  meta:
    description = "MACOS.e4644f7"

  strings:
    $a1 = "_system"
    $a2 = "base64 --decode "

    $b1 = { E8 ?? ?? 00 00 31 FF 48 89 C6 E8 ?? ?? 00 00 }

    $b3 = { 48 8B ?? ?? ?? 00 00 48 8D ?? ?? ?? 00 00 }

    $b4 = { 48 89 ?? E8 ?? 00 00 00 48 8B ?? D0 }

  condition:
    BINARYALERT_Macho_PRIVATE and all of them
}