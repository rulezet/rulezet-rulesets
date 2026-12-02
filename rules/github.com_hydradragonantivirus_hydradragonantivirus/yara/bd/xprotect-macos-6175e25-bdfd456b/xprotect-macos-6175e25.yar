rule XProtect_MACOS_6175e25 {
  meta:
    description = "MACOS.6175e25"

  strings:
    $a1 = { 00 25 40 25 40 25 40 25 40 00 25 63 00 }
    $a2 = "deleteAppBySelf"
    $a3 = "encryptDecryptOperation"
    $a4 = "EncodeDecodeOps"
    $a5 = "creatFileOnTemp:scrpName:"

  condition:
    BINARYALERT_Macho_PRIVATE and all of ($a*) and filesize < 200KB
}