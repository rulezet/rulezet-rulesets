rule capa_debug_build: CAPA {
  meta:
    description  = "debug build (converted from capa rule)"
    namespace    = "executable/pe/debug"
    author       = "william.ballenthin@fireeye.com"
    scope        = "file"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/debug-build.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bkv = "Assertion failed!" ascii wide
    $str_bkw = "Assertion failed:" ascii wide

  condition:
    capa_pe_file and
    (
      $str_bkv
      or $str_bkw
    )
}