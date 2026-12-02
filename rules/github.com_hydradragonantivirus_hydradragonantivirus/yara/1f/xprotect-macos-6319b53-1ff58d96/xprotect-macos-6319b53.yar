rule XProtect_MACOS_6319b53 {
  meta:
    description = "MACOS.6319b53"

  strings:
    $a = "_uuid_generate_random"
    $b = "_uuid_unparse"
    $c = "_sysctl"
    $d = "_syslog"
    $e = "_getgrgid"
    $f = "_getpwuid"
    $g = "_SecTransformExecute"
    $h = "_IOServiceMatching"
    $i = "_IOServiceGetMatchingService"
    $j = "BerTagged"
    $k = "berContent"
    $l = "berLengthBytes"
    $m = "IOPlatformUUID"
    $n = "IOPlatformSerialNumber"

  condition:
    BINARYALERT_Macho_PRIVATE and all of them and filesize < 4MB
}