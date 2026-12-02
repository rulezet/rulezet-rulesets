rule macos_adload_search_agent_qls_str {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $str_1      = "HOME="
    $str_2      = "Dispaly=:0"
    $str_3      = "_putenv"
    $str_unique = "raiseUnimplemented"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 1MB and all of them
}