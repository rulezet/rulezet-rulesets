rule macos_adload_search_agent_qls {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $obf_code = {
      b8 ?? ?? ?? ?? 49 89 45
      28 49 83 65 50 00 49 83
      65 48 00 49 83 65 40 00
      49 83 65 38 00 49 83 65
      30 00 49 89 45 58 49 83
      a5 80 00 00 00 00 49 83
      65 78 00 49 83 65 70 00
      49 83 65 68 00 49 83 65
      60 00 b9 ?? ?? ?? ??
    }
    $s_unique = "raiseUnimplemented"

  condition:
    BINARYALERT_Macho_PRIVATE and all of them and filesize < 500KB
}