rule capa_hash_data_via_BCrypt: CAPA T1027 C0029 {
  meta:
    description  = "hash data via BCrypt (converted from capa rule)"
    namespace    = "data-manipulation/hashing"
    author       = "michael.hunhoff@fireeye.com"
    scope        = "function"
    attack       = "Defense Evasion::Obfuscated Files or Information [T1027]"
    mbc          = "Cryptography::Cryptographic Hash [C0029]"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/hash-data-via-bcrypt.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_blg = /\bBCryptHash(A|W)?\b/ ascii wide
    $api_blh = /\bBCryptHashData(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      (
        $api_blg
        or (
          $api_blh
        )
      )
    )
}