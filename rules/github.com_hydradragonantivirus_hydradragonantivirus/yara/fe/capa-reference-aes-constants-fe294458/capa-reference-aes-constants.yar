rule capa_reference_AES_constants: CAPA T1027 {
  meta:
    description  = "reference AES constants (converted from capa rule)"
    namespace    = "data-manipulation/encryption/aes"
    author       = "william.ballenthin@fireeye.com"
    scope        = "function"
    attack       = "Defense Evasion::Obfuscated Files or Information [T1027]"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/reference-aes-constants.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $bif = { 50 A7 F4 51 53 65 41 7E }      $big = { 63 7C 77 7B F2 6B 6F C5 }      $bih = { 52 09 6A D5 30 36 A5 38 }  
  condition:
    capa_pe_file and
    (
      $bif
      or $big
      or $bih
    )
}