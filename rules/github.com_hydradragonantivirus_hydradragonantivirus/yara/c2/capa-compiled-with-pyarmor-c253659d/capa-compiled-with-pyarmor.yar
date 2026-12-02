rule capa_compiled_with_pyarmor: CAPA T1059_006 {
  meta:
    description  = "compiled with pyarmor (converted from capa rule)"
    namespace    = "compiler/pyarmor"
    author       = "@stvemillertime, @itreallynick"
    scope        = "file"
    attack       = "Execution::Command and Scripting Interpreter::Python [T1059.006]"
    attack       = "Defense Evasion::Obfuscated Files or Information::Software Packing [1027.002]"
    references   = "https://twitter.com/stvemillertime/status/1349032548580483073"
    hash         = "a0fb20bc9aa944c3a0a6c4545c195818"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/compiler/pyarmor/compiled-with-pyarmor.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bmx = "pyarmor_runtimesh" ascii wide
    $str_bmy = "PYARMOR" ascii wide
    $str_bmz = "__pyarmor__" ascii wide
    $str_bna = "PYARMOR_SIGNATURE" ascii wide

  condition:
    capa_pe_file and
    (
      $str_bmx
      or $str_bmy
      or $str_bmz
      or $str_bna
    )
}