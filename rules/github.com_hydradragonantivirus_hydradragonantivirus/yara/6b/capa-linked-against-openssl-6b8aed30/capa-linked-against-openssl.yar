rule capa_linked_against_OpenSSL: CAPA C0059 {
  meta:
    description  = "linked against OpenSSL (converted from capa rule)"
    namespace    = "linking/static/openssl"
    author       = "william.ballenthin@fireeye.com"
    scope        = "file"
    mbc          = "Cryptography::Crypto Library [C0059]"
    hash         = "6cc148363200798a12091b97a17181a1"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/linking/static/openssl/linked-against-openssl.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_ath = "RC4 for x86_64, CRYPTOGAMS by <appro@openssl.org>" ascii wide
    $str_ati = "AES for x86_64, CRYPTOGAMS by <appro@openssl.org>" ascii wide
    $str_atj = "DSA-SHA1-old" ascii wide

  condition:
    capa_pe_file and
    (
      $str_ath
      or $str_ati
      or $str_atj
    )
}