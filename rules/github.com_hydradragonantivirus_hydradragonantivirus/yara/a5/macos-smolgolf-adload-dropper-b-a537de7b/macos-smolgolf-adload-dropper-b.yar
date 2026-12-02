rule macos_smolgolf_adload_dropper_B {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $str1 = "_os/exec.init.0.func1"
    $str2 = "_net/http.http2h1ServerKeepAlivesDisabled"
    $str3 = "compareSearchAddrTo"
    $str4 = "obfuscatedTicketAge"
    $str5 = "(*ReqProxyConds).Do.func1"
    $str6 = "copyOrWarn"

  condition:
    BINARYALERT_Macho_PRIVATE and all of them and filesize < 7MB
}