rule XProtect_MACOS_CRAPYRATOR_A1 {
  meta:
    description = "MACOS.CRAPYRATOR.A1"

  strings:
    $ = { 46 61 69 6c 65 64 21 00 4e 6f 74 68 69 6e 67 20 74 6f 20 64 6f 21 00 53 75 63 63 65 73 73 21 00 74 6f 6f 6c 00 }
    $ = "-[Elevate run:]"

  condition:
    BINARYALERT_Macho_PRIVATE and all of them and filesize < 1MB
}