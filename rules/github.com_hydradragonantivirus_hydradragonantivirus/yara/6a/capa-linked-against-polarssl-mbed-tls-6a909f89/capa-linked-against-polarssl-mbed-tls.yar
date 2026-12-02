rule capa_linked_against_PolarSSL_mbed_TLS: CAPA C0059 {
  meta:
    description  = "linked against PolarSSL/mbed TLS (converted from capa rule)"
    namespace    = "linking/static/polarssl"
    author       = "william.ballenthin@fireeye.com"
    scope        = "file"
    mbc          = "Cryptography::Crypto Library [C0059]"
    hash         = "232b0a8546035d9017fadf68398826edb0a1e055566bc1d356d6c9fdf1d7e485"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/linking/static/polarssl/linked-against-polarsslmbed-tls.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_atk = "PolarSSLTest" ascii wide
    $str_atl = "mbedtls_cipher_setup" ascii wide
    $str_atm = "mbedtls_pk_verify" ascii wide
    $str_atn = "mbedtls_ssl_write_record" ascii wide
    $str_ato = "mbedtls_ssl_fetch_input" ascii wide

  condition:
    capa_pe_file and
    (
      $str_atk
      or $str_atl
      or $str_atm
      or $str_atn
      or $str_ato
    )
}