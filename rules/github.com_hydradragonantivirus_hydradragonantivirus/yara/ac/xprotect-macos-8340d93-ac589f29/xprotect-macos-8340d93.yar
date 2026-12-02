rule XProtect_MACOS_8340d93 {
  meta:
    description = "MACOS.8340d93"

  strings:
    $s1  = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_14_3) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/12.0.2 Safari/605.1.15"
    $s2  = "_Base64Encode"
    $s3  = "_CurlSendRecv"
    $s4  = "_DownAct"
    $s5  = "_GenerateFileName"
    $s6  = "_GetInfoLine"
    $s7  = "_GetInternalIP"
    $s8  = "_GetUserName"
    $s9  = "_Get_SW_VER"
    $s10 = "_SinSleep"
    $s11 = "_SinZeroMemory"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 100KB and all of them
}