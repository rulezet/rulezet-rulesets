rule XProtect_MACOS_da36796 {
  meta:
    description = "MACOS.da36796"

  strings:
    $ = "MetaInstaller"
    $ = "SilentInstallerWindow"
    $ = "installer.plist"
    $ = "metadataURL"
    $ = "reportURL"

  condition:
    BINARYALERT_Macho_PRIVATE and all of them and filesize < 1MB
}