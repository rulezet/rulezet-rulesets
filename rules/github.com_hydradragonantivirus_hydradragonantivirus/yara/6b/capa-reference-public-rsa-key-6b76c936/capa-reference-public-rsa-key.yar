rule capa_reference_public_RSA_key: CAPA C0028 {
  meta:
    description  = "reference public RSA key (converted from capa rule)"
    namespace    = "data-manipulation/encryption/rsa"
    author       = "moritz.raabe@fireeye.com"
    scope        = "function"
    mbc          = "Cryptography::Encryption Key [C0028]"
    hash         = "b7b5e1253710d8927cbe07d52d2d2e10"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/data-manipulation/encryption/rsa/reference-public-rsa-key.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $awk = { 06 02 00 00 00 A4 00 00 52 53 41 31 }

  condition:
    capa_pe_file and
    (
      $awk
    )
}