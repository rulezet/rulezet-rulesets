rule macos_adload_kotlin_agent {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $ioreg_cmd = "ioreg -rd1 -c IOPlatformExpertDevice | awk '/IOPlatformUUID/ { split($0, line, \"\\\"\"); printf(\"%s\", line[4]); }'" wide
    $kotlin    = "_kfun:#main()"

  condition:
    BINARYALERT_Macho_PRIVATE and all of them
}