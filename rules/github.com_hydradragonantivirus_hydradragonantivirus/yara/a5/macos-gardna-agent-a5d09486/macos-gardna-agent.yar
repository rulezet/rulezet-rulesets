rule macos_gardna_agent {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $logString = "error executing commands"
    $binPathA  = "/bin/cat"
    $binPathB  = "/bin/bash"
    $swift5    = "__swift5_typeref"

  condition:
    filesize < 100KB and BINARYALERT_Macho_PRIVATE and all of them
}