rule XProtect_MACOS_BUNDLORE_Symbols {
  meta:
    description = "MACOS.BUNDLORE"

  strings:
    $tbt_check_if_mm_search_exists                   = "__tbt_checkIfmmSearchExists:"
    $tbt_check_if_file_exisrs_at_application_support = "__tbt_checkIfFileExitsAtApplicationsSupport:"

  condition:
    BINARYALERT_Macho_PRIVATE and any of them
}