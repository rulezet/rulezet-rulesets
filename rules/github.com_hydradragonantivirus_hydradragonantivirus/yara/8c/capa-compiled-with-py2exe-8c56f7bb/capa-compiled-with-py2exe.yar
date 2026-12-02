rule capa_compiled_with_py2exe: CAPA {
  meta:
    description  = "compiled with py2exe (converted from capa rule)"
    namespace    = "compiler/py2exe"
    author       = "@_re_fox"
    scope        = "basic block"
    hash         = "ed888dc2f04f5eac83d6d14088d002de"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/compiler/py2exe/compiled-with-py2exe.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bob = "PY2EXE_VERBOSE" ascii wide
    $api_boc = /\bgetenv(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      $str_bob
      and $api_boc
    )
}