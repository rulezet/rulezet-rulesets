rule XProtect_MACOS_6e6bed7 {
  meta:
    description = "MACOS.6e6bed7"

  strings:
    $a  = "webView:decidePolicyForNavigationAction:decisionHandler:"
    $b  = "NSTask"
    $c  = { 5f 70 63 6c 6f 73 65 00 5f 70 6f 70 65 6e }
    $d1 = { (19 | 17) 6d 1b (d1 | 51) }
    $d2 = { 44 8d b4 08 25 f9 ff ff }
    $d3 = { 89 16 40 38 e9 03 29 2a }
    $d4 = { 41 8a 14 0e f6 d2 88 14 08 }
    $d5 = { 5a 07 00 91 88 03 13 4a }

  condition:
    BINARYALERT_Macho_PRIVATE and $a and ($b or $c) and (1 of ($d*)) and filesize < 500KB
}