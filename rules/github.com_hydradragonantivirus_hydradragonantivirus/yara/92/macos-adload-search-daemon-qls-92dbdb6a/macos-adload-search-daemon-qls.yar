rule macos_adload_search_daemon_qls {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $obf_code = {
      b9 ?? ?? ?? ?? 49 89 4d
      28 49 89 45 50 49 89 45
      48 49 89 45 40 49 89 45
      38 49 89 45 30 49 89 4d
      58 49 89 85 80 00 00 00
      49 89 45 78 49 89 45 70
      49 89 45 68 49 89 45 60
      ba ?? ?? ?? ??
    }
    $s_unique = "raiseUnimplemented"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 2MB and all of them
}