rule capa_compiled_with_MinGW_for_Windows: CAPA {
  meta:
    description  = "compiled with MinGW for Windows (converted from capa rule)"
    namespace    = "compiler/mingw"
    author       = "william.ballenthin@fireeye.com"
    scope        = "file"
    hash         = "5b3968b47eb16a1cb88525e3b565eab1"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/compiler/mingw/compiled-with-mingw-for-windows.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bmr = "Mingw runtime failure:" ascii wide
    $str_bms = "_Jv_RegisterClasses" ascii wide

  condition:
    capa_pe_file and
    (
      $str_bmr
      and $str_bms
    )
}