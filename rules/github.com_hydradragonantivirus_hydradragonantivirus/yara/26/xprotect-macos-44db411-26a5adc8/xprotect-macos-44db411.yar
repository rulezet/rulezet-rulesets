rule XProtect_MACOS_44db411 {
  meta:
    description          = "MACOS.44db411"
    gk_first_launch_only = true
    match_type           = 2

  strings:
    $a1 = "/Users/%@/Library/Application Support/Smart Mac Care/licenseinfo.plist"
    $b1 = "isExpiredLicense"
    $b2 = "isValidLicense"
    $b3 = "isMoreLicense"
    $b4 = "isKeysIncorrect"
    $b5 = "daysRemaining"
    $c1 = "com.tuneupmymac"

  condition:
    BINARYALERT_Macho_PRIVATE and
    filesize < 8MB and
    all of them

}