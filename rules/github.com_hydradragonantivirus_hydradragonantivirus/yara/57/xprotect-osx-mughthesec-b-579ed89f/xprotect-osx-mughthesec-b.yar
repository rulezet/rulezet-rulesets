rule XProtect_OSX_Mughthesec_B {
  meta:
    description = "OSX.Mughthesec.B"

  strings:
    $a1 = "BundleMeUp"
    $a2 = "PublisherOfferState"
    $a3 = "InstallProgressState"
    $a4 = "AdvertiserOfferState"
    $b1 = "BerTaggedData"
    $b2 = "BERPrintVisitor"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 3000000 and all of them
}