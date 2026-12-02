rule XProtect_MACOS_51f7dde {
  meta:
    description = "MACOS.51f7dde"

  strings:
    $a  = "com.refog.viewer"
    $b  = "SmokeController"
    $c1 = "updateSmokeStatus"
    $c2 = "pauseSmoke:"
    $c3 = "resumeSmoke:"
    $c4 = "stopSmoke:"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 2MB and all of them
}