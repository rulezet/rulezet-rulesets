rule macos_magicplant_dropper_function: adware {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $decode_routine = { 55 48 89 E5 41 57 41 56 53 48 83 EC 48 49 89 FE 48 8B 05 ?? ?? ?? ?? 48 8B 00 48 89 45 E0 48 8D 05 ?? ?? ?? ?? 48 89 45 A8 4C 8B 7D A8 48 C7 45 B0 00 00 00 00 48 8B 45 B0 48 83 F8 12 73 40 48 8B 75 B0 4C 89 FF E8 ?? ?? ?? ?? 0F B6 18 4C 89 FF 48 83 C7 12 48 8B 75 B0 E8 ?? ?? ?? ?? 0F B6 00 29 C3 88 5D BF 8A 45 BF 48 8B 4D B0 88 44 0D C0 48 8B 45 B0 48 83 C0 01 48 89 45 B0 EB B6 48 8D 75 C0 48 89 F2 48 83 C2 11 4C 89 F7 E8 ?? ?? ?? ?? 48 8B 45 E0 48 8B 0D ?? ?? ?? ?? 48 8B 09 48 29 C1 75 02 EB 05 E8 ?? ?? ?? ?? 48 83 C4 48 5B 41 5E 41 5F 5D C3 }

  condition:
    BINARYALERT_Macho_PRIVATE and $decode_routine and filesize < 250KB
}