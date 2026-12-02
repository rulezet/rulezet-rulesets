rule XProtect_AdLoad_B_1 {
  meta:
    description = "OSX.AdLoad.B.1"

  strings:
    $a1 = "setInstallFinishedText"
    $a2 = "setFinishTickImageView"
    $a3 = "OfferController"
    $a4 = "&OFFER_ID=%@"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 400000 and (all of ($a*))
}