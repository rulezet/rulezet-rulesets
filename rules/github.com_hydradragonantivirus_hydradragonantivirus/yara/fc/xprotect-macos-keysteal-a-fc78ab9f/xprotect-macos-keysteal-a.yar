rule XProtect_MACOS_KEYSTEAL_A {
  meta:
    description = "MACOS.KEYSTEAL.A"

  strings:
    $ = "data:application/x-apple-aspen-mobileprovision;base64,%@"
    $ = { 00 6E 65 77 64 65 76 00 6E 65 77 69 64 00 67 6F 67 6F 67 6F 00 }
    $ = "{\"data\":\"%@\"}"

  condition:
    BINARYALERT_Macho_PRIVATE and all of them and filesize < 1MB
}