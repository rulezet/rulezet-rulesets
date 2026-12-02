rule macos_toydrop_a {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $webView = "webView:decidePolicyForNavigationAction:decisionHandler:"
    $nstask  = "NSTask"
    $process = "_pclose\x00_popen"
    $codeA   = { (19 | 17) 6d 1b (d1 | 51) }
    $codeB   = { 44 8d b4 08 25 f9 ff ff }
    $codeD   = { 89 16 40 38 e9 03 29 2a }
    $codeE   = { 41 8a 14 0e f6 d2 88 14 08 }
    $codeF   = { 5a 07 00 91 88 03 13 4a }

  condition:
    BINARYALERT_Macho_PRIVATE and #webView > 1 and ($nstask or $process) and (1 of ($code*)) and filesize < 500KB
}