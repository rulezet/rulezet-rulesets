rule XProtect_MACOS_e71e847 {
  meta:
    description = "MACOS.e71e847"

  strings:
    $a = "spmDomain"
    $b = "extIdParam"
    $c = "idParam"
    $d = "loggingUrl"
    $e = "srchProxyURL"
    $f = "getLoggingUrl"
    $g = "SafariExtensionViewController"
    $h = "popoverViewController"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 500KB and all of them
}