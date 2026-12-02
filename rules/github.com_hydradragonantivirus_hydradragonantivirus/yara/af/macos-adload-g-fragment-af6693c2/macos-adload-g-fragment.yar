rule macos_adload_g_fragment {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $framgment_thing = "=?CLMNPS"
    $chrome_url      = "https://clients2.google.com/service/update2/crx"

  condition:
    BINARYALERT_Macho_PRIVATE and
    all of them
}