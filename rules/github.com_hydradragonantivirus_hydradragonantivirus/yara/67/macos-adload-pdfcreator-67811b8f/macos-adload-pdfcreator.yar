rule macos_adload_pdfcreator {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $code = { 46 32 ?4 3? [0-1] 48 8b 45 80 48 8b 4d 88 48 89 ca 48 c1 ea 3e }
    $s    = "initWithBase64EncodedString:options:"

  condition:
    BINARYALERT_Macho_PRIVATE and all of them
}