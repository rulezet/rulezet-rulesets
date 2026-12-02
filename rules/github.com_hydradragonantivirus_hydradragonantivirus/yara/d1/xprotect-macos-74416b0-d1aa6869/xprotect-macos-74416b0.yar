rule XProtect_MACOS_74416b0 {
  meta:
    description = "MACOS.74416b0"

  strings:
    $a1 = "MACHINEID=\"$(ioreg -ad2 -c IOPlatformExpertDevice | xmllint --xpath '//key[.=\"IOPlatformUUID\"]/following-sibling::*[1]/text()' -)\";CONTENT=$(curl --connect-timeout 90"

    $a2 = "eval \"$CONTENT\""

    $a3 = "_system"

    $b1 = { 49 89 C7 48 BF 2F 75 73 72 2F 73 62 69 48 BE 6E 2F 63 68 6F 77 6E EF }

    $b2 = { 49 89 C6 48 BF 2F 62 69 6E 2F 63 68 6D 48 BE 6F 64 00 00 00 00 00 EA }

    $b3 = "(ioreg -ad2 -c IOPlatformExpertDevice | xmllint --xpath '//key[.=\"IOPlatformUUID\"]/following-sibling::*[1]"

    $b4 = { 28 73 77 5f 76 65 72 73 20 2d 70 72 6f 64 75 63 74 4e 61 6d 65 29 00 00 00 00 00 00 00 00 00 00 28 73 77 5f 76 65 72 73 20 2d 70 72 6f 64 75 63 74 56 65 72 73 69 6f 6e 29 }

    $b5 = { 48 B9 6F 73 5F 76 65 72 73 69 }

    $b6 = { 48 B8 6E 6F 74 5F 6C 61 75 6E 48 89 05 6E A2 00 00 48 B8 63 68 65 64 00 00 00 EC }

  condition:
    filesize < 100KB and BINARYALERT_Macho_PRIVATE and ((all of ($a*)) or (all of ($b*)))
}