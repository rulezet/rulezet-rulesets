rule XProtect_MACOS_PIRRIT_A {
  meta:
    description = "MACOS.PIRRIT.A"

  strings:
    $ = "{PUvP_"
    $ = "@_IOServiceMatching"
    $ = "UDRGp0SARARARARARA`EIRBRCp"
    $ = "@_IORegistryEntryCreateCFProperty"
    $ = { 00 65 4B 39 B4 2E CA F0 0F D4 02 B6 6D 69 10 86 D2 4F E7 CF 28 8C 1D 78 0C C3 22 6F A7 14 0A 10 11 43 6E 8A DE C8 66 C7 C4 AB C1 49 2C EA D1 75 88 73 66 FD E5 0B D2 67 8B 95 C9 BD 41 96 5E AA 92 E1 CA F0 }

  condition:
    BINARYALERT_Macho_PRIVATE and all of them
}