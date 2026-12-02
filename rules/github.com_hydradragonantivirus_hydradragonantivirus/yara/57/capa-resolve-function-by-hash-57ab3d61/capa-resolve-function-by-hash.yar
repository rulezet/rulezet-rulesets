rule capa_resolve_function_by_hash: CAPA T1027_005 {
  meta:
    description  = "resolve function by hash (converted from capa rule)"
    namespace    = "linking/runtime-linking"
    author       = "william.ballenthin@fireeye.com"
    scope        = "function"
    attack       = "Defense Evasion::Obfuscated Files or Information::Indicator Removal from Tools [T1027.005]"
    references   = "https://www.fireeye.com/blog/threat-research/2012/11/precalculated-string-hashes-reverse-engineering-shellcode.html"
    references   = "https://pastebin.com/ci5XYW4P"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/resolve-function-by-hash.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $num_bky = { 5B BC 4A 6A }      $num_bkz = { 5D 68 FA 3C }      $num_bla = { 8E 4E 0E EC }      $num_blb = { AA FC 0D 7C }      $num_blc = { 54 CA AF 91 }      $num_bld = { B8 0A 4C 53 }      $num_ble = { 1A 06 7F FF }      $num_blf = { EF CE E0 60 }  
  condition:
    capa_pe_file and
    (
      $num_bky
      or $num_bkz
      or $num_bla
      or $num_blb
      or $num_blc
      or $num_bld
      or $num_ble
      or $num_blf
    )
}