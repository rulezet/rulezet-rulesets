rule capa_compiled_with_Nim: CAPA {
  meta:
    description  = "compiled with Nim (converted from capa rule)"
    namespace    = "compiler/nim"
    author       = "michael.hunhoff@fireeye.com"
    scope        = "file"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/compiled-with-nim.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_bii = /NimMain/ ascii wide
    $re_bij = /NimMainModule/ ascii wide
    $re_bik = /NimMainInner/ ascii wide
    $re_bil = /io.nim$/ ascii wide
    $re_bim = /fatal.nim$/ ascii wide
    $re_bin = /system.nim$/ ascii wide
    $re_bio = /alloc.nim$/ ascii wide
    $re_bip = /osalloc.nim$/ ascii wide

  condition:
    capa_pe_file and
    (
      $re_bii
      or $re_bij
      or $re_bik
      or $re_bil
      or $re_bim
      or $re_bin
      or $re_bio
      or $re_bip
    )
}