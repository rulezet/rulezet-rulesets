rule XProtect_MACOS_CRAPYRATOR_A2 {
  meta:
    description = "MACOS.CRAPYRATOR.A2"

  strings:
    $ = "lastExecutedScriptHash"
    $ = { dc 22 b6 f8 2e 21 ab 13 c0 b4 59 c8 10 af 39 60 }

  condition:
    BINARYALERT_Macho_PRIVATE and all of them and filesize < 1MB
}