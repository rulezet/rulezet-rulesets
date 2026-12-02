rule XProtect_MACOS_c592675 {
  meta:
    description = "MACOS.c592675"

  strings:
    $a = "Lumberjack"
    $b = "iamroot"
    $c = "ShExecutor"

  condition:
    BINARYALERT_Macho_PRIVATE and 2 of them
}