rule capa_encrypt_data_using_Salsa20_or_ChaCha: CAPA T1027 {
  meta:
    description  = "encrypt data using Salsa20 or ChaCha (converted from capa rule)"
    namespace    = "data-manipulation/encryption/salsa20"
    author       = "moritz.raabe@fireeye.com"
    scope        = "function"
    attack       = "Defense Evasion::Obfuscated Files or Information [T1027]"
    references   = "http://cr.yp.to/snuffle/ecrypt.c"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/encrypt-data-using-salsa20-or-chacha.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
        $str_baz = "expand 32-byte k = sigma" ascii wide
    $str_bba = "expand 16-byte k = tau" ascii wide
    $str_bbb = "expand 32-byte kexpand 16-byte k" ascii wide
    $str_bbc = "expa" ascii wide
    $str_bbd = "nd 3" ascii wide
    $str_bbe = "2-by" ascii wide
    $str_bbf = "te k" ascii wide
    $num_bbg = "expa"
    $num_bbh = "nd 3"
    $num_bbi = "2-by"
    $num_bbj = "te k"

  condition:
    capa_pe_file and
    (
      $str_baz
      or $str_bba
      or $str_bbb
      or (
        $str_bbc
        and $str_bbd
        and $str_bbe
        and $str_bbf
      )
      or (
        $num_bbg
        and $num_bbh
        and $num_bbi
        and $num_bbj
      )
    )
}