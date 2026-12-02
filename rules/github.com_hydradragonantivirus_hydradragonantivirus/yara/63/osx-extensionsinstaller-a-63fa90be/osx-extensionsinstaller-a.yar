rule OSX_ExtensionsInstaller_A {
  meta:
    description = "OSX.ExtensionsInstaller.A"

  strings:
    $a1 = "removeXattrTo"
    $a2 = "getCryptedDataFromUrl"
    $a3 = "getBestOfferConfig:acceptedOffers"
    $b1 = "SafariExtensionInstaller"
    $b2 = "TarCompressor"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 2500000 and all of them
}