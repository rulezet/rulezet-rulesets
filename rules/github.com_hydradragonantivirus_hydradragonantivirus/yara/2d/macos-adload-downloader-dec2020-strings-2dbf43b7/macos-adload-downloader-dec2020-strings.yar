rule macos_adload_downloader_dec2020_strings {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $method1 = "_TtC9Installer14ViewController"
    $method2 = "_TtC9Installer11AppDelegate"

    $import1 = "swift_getExistentialTypeMetadata"
    $import2 = "swift_getTypeContextDescriptor"
    $import3 = "swift_getObjCClassMetadata"
    $import4 = "objc_addLoadImageFunc"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize > 350KB and filesize < 3MB and all of them
}