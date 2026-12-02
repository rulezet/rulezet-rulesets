rule XProtect_MACOS_bd64115 {
  meta:
    description = "MACOS.bd64115"

  strings:
    $s1 = "https://coingotrade.com/update_coingotrade.php"
    $s2 = "ver=%d&timestamp=%ld"
    $s3 = "CoinGoTrade 1.0 (Check Update Osx)"
    $s4 = "/private/tmp/updatecoingotrade"
    $s5 = "kupay_updater_mac_new-5555494494651c762e2537e1b2f12d01d3c437c7"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 100KB and all of them
}