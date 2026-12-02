rule XProtect_MACOS_d1e06b8 {
  meta:
    description = "MACOS.d1e06b8"

  strings:
    $a1 = { 2f 00 2f 00 2a 00 45 00 72 00 72 00 6f 00 72 00 43 00 6f 00 64 00 65 00 2a 00 5c 00 5c 00 }
    $a2 = { 28 00 3c 00 5e 00 5e 00 5e 00 5e 00 3e 00 29 00 }
    $a3 = "trackingXML"
    $a4 = { 41 00 6c 00 6c 00 49 00 6e 00 73 00 74 00 61 00 6c 00 6c 00 65 00 64 00 41 00 70 00 70 00 73 00 }
    $a5 = "offer_parameter"
    $a6 = { 6f 00 66 00 66 00 65 00 72 00 5f 00 69 00 64 00 }

  condition:
    PE and all of ($a*) and filesize < 200KB
}