rule capa_compiled_with_Go: CAPA COMPILER GO FILE {
  meta:
    description  = "compiled with Go (converted from capa rule)"
    namespace    = "compiler/go"
    author       = "michael.hunhoff@fireeye.com"
    scope        = "file"
    hash         = "49a34cfbeed733c24392c9217ef46bb6"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/compiler/go/compiled-with-go.yml"
    date         = "2021-05-25"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $file_str_bmm = "Go build ID:" ascii wide
    $file_str_bmn = "go.buildid" ascii wide
    $file_str_bmo = "Go buildinf:" ascii wide

  condition:
    capa_pe_file and
    (
      $file_str_bmm
      or $file_str_bmn
      or $file_str_bmo
    )
}