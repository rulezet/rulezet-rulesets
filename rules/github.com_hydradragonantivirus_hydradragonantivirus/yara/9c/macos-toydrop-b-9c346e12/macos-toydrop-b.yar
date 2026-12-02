rule macos_toydrop_b {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $webview = "webview.New"
    $base64  = "encoding/base64.(*Encoding).DecodeString"
    $code    = { (45 | 46) 0f b6 (2c | 24) (02 | 22) 45 31 (ea | e1) }

  condition:
    BINARYALERT_Macho_PRIVATE and all of them
}