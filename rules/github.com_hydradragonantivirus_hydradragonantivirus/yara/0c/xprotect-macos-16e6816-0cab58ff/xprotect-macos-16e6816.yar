rule XProtect_MACOS_16e6816 {
  meta:
    description = "MACOS.16e6816"

  strings:
    $ = "ExtractSafeStoragePassword"
    $ = "DecryptKeychain"
    $ = "DumpKeyChain"
    $ = "UploadKeychain"
    $ = "ZipFolder"
    $ = "GetSeeds"
    $ = "CURRENTChanDirCoinomiConvertCookiesCreatedCypriot"
    $ = "EvictNS"

  condition:
    BINARYALERT_Macho_PRIVATE and 6 of them and filesize < 30MB
}