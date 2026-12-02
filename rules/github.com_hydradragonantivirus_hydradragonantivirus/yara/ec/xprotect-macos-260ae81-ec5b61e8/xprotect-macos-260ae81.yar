rule XProtect_MACOS_260ae81 {
  meta:
    description = "MACOS.260ae81"

  strings:
    $s1 = "MediaRemote.app"
    $s2 = "WatchCat.app"
    $s3 = "sw_vers -productName"
    $s4 = "sw_vers -productVersion"
    $s5 = "sw_vers -buildVersion"
    $s6 = "whoami"
    $s7 = "ps -e -o command"
    $s8 = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_13_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/12.0.2 Safari/605.1.15"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 500KB and all of them
}