rule capa_linked_against_Crypto__: CAPA C0059 {
  meta:
    description  = "linked against Crypto++ (converted from capa rule)"
    namespace    = "linking/static/cryptopp"
    author       = "moritz.raabe@fireeye.com"
    scope        = "file"
    mbc          = "Cryptography::Crypto Library [C0059]"
    hash         = "8BA66E4B618FFDC8255F1DF01F875DDE6FD0561305D9F8307BE7BB11D02AE363"
    hash         = "66602B5FAB602CB4E6F754748D249542"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/linking/static/cryptopp/linked-against-crypto.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_atb = "Cryptographic algorithms are disabled after a power-up self test failed." ascii wide
    $str_atc = ": this object requires an IV" ascii wide
    $str_atd = "BER decode error" ascii wide
    $str_ate = ".?AVException@CryptoPP@@" ascii wide
    $str_atf = "FileStore: error reading file" ascii wide
    $str_atg = "StreamTransformationFilter: PKCS_PADDING cannot be used with " ascii wide

  condition:
    capa_pe_file and
    (
      $str_atb
      or $str_atc
      or $str_atd
      or $str_ate
      or $str_atf
      or $str_atg
    )
}