rule XProtect_MACOS_f4a3a92 {
  meta:
    description = "MACOS.f4a3a92"

  strings:
    $s1 = "jGzAcN6k4VsTRn9"
    $s2 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/72.0.3626.121 Safari/537.36"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 100KB and all of them
}