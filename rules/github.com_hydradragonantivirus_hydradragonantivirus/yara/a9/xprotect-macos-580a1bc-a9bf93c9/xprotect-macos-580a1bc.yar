rule XProtect_MACOS_580a1bc {
  meta:
    description = "MACOS.580a1bc"

  strings:
    $s1 = "sw_vers -productName"
    $s2 = "sw_vers -productVersion"
    $s3 = "sw_vers -buildVersion"
    $s4 = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_13_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/12.0.2 Safari/605.1.15"
    $s5 = "com.apple.watchcat.plist"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 500KB and all of them
}