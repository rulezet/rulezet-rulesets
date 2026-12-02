rule XProtect_MACOS_2b3d4cb {
  meta:
    description = "MACOS.2b3d4cb"

  strings:
    $s1 = "ConnModel"
    $s2 = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_12_6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/66.0.3359.139 Safari/537.36"
    $s3 = "1replyFinished()"
    $s4 = "2finished()"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 100KB and all of them
}