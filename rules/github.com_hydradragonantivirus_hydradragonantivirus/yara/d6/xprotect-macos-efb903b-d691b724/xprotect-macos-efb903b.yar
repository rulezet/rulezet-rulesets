rule XProtect_MACOS_efb903b {
  meta:
    description = "MACOS.efb903b"

  strings:
    $a = "_dispatch_async"

    $b1 = "CDDSMacBaseInfo"
    $b2 = "http://cgi1.apnic.net/cgi-bin/my-ip.php"

    $c = "%@/MGD/"

    $d1 = "DriveCreds"
    $d2 = "getDriveToMemory"
    $d3 = "checkDriveCmdFileList"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 2MB and
    all of ($a*) and
    (any of ($b*) or all of ($c*)) and
    2 of ($d*)
}