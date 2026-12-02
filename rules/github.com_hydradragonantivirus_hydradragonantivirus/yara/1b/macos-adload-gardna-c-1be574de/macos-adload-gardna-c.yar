rule macos_adload_gardna_c {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $bash     = "/bin/bash"
    $cat      = "/bin/cat"
    $swift    = "_swift"
    $guardian = "guardian"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 100KB and all of them
}