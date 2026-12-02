rule XProtect_MACOS_d98ded3 {
  meta:
    description = "MACOS.d98ded3"

  strings:
    $a1 = { 50 58 (90 90 | 90 90 90 | 90 90 90 90 | 90 90 90 90 90) 50 58 (90 90 | 90 90 90 | 90 90 90 90 | 90 90 90 90 90) }
    $a2 = { 50 50 58 (90 90 | 90 90 90 | 90 90 90 90 | 90 90 90 90 90) 58 (90 90 | 90 90 90 | 90 90 90 90 | 90 90 90 90 90) }
    $a3 = { 50 50 50 58 (90 90 | 90 90 90 | 90 90 90 90 | 90 90 90 90 90) 58 (90 90 | 90 90 90 | 90 90 90 90 | 90 90 90 90 90) 58 (90 90 | 90 90 90 | 90 90 90 90 | 90 90 90 90 90) }
    $b1 = "_CFUUIDCreate"
    $b2 = "_CFUUIDCreateString"
    $c1 = "_system"
    $c2 = "launchedTaskWithLaunchPath:arguments:"

  condition:
    BINARYALERT_Macho_PRIVATE and any of ($a*) and all of ($b*) and any of ($c*) and filesize < 5MB
}