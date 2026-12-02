rule XProtect_MACOS_644e18d {
  meta:
    description = "MACOS.644e18d"

  strings:
    $a = "connectToProxyManager"
    $b = "connectToDestination"
    $c = "heartbeatSender"
    $d = "connectToCnc"
    $e = "proxit.com/peer"

  condition:
    BINARYALERT_Macho_PRIVATE and 2 of them
}