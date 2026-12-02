rule XProtect_MACOS_8d038b3 {
  meta:
    description = "MACOS.8d038b3"

  strings:
    $s1 = "_is_sierra"
    $s2 = "_find_macho"
    $s3 = "_find_epc"
    $s4 = "_resolve_symbol"
    $s5 = "_memory_exec2"
    $s6 = "_memory_exec"
    $s7 = "_load_from_memory"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 100KB and all of them
}