rule XProtect_MACOS_1afcb8b {
  meta:
    description = "MACOS.1afcb8b"

  strings:
    $a = "webview.New"
    $b = "encoding/base64.(*Encoding).DecodeString"
    $c = { (45 | 46) 0f b6 (2c | 24) (02 | 22) 45 31 (ea | e1) }

  condition:
    BINARYALERT_Macho_PRIVATE and all of them
}