rule XProtect_MACOS_ADLOAD_FMT {
  meta:
    description = "MACOS.ADLOAD.FMT"

  strings:
    $ = "_Tt%cSs%zu%.*s%s"
    $ = "_Tt%c%zu%.*s%zu%.*s%s"
    $ = { 20 0a 0d 09 0c 0b }

  condition:
    BINARYALERT_Macho_PRIVATE and all of them
}