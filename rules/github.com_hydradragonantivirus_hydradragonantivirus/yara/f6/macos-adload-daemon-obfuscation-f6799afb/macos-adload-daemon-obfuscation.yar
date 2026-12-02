rule macos_adload_daemon_obfuscation {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $symbolA = "_CFHTTPMessageCreateRequest"
    $symbolB = "_CFHTTPMessageSetHeaderFieldValue"
    $symbolE = "basic_string"

    $codeA = { 8a 44 19 ff 8b 0c 19 44 01 e9 28 c8 88 45 d7 48 8b 4d a8 48 3b 4d b0 }

    $codeB = {
      8a 51 ff
      8a 18
      88 59 ff
      88 10
      48 ff c8
      48 39 c1
      48 8d 49 01
      72 ea
    }

  condition:
    BINARYALERT_Macho_PRIVATE and (#codeA + #codeB) > 70 and all of ($symbol*)
}