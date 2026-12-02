rule XProtect_MACOS_c723519 {
  meta:
    description = "MACOS.c723519"

  strings:
    $s1 = "_m_Config"
    $s2 = "__Z9SetConfigv"
    $s3 = "__Z10LoadConfigv"
    $s4 = "__Z10SaveConfigv"
    $s5 = "__Z13MessageThreadv"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 100KB and all of them
}