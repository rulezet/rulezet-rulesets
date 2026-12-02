rule capa_encrypt_or_decrypt_data_via_BCrypt: CAPA T1027 C0031 C0027 {
  meta:
    description  = "encrypt or decrypt data via BCrypt (converted from capa rule)"
    namespace    = "data-manipulation/encryption"
    author       = "michael.hunhoff@fireeye.com"
    scope        = "function"
    attack       = "Defense Evasion::Obfuscated Files or Information [T1027]"
    mbc          = "Cryptography::Decrypt Data [C0031]"
    mbc          = "Cryptography::Encrypt Data [C0027]"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/encrypt-or-decrypt-data-via-bcrypt.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_bit = /\bBCryptDecrypt(A|W)?\b/ ascii wide
    $api_biu = /\bBCryptEncrypt(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      (
        $api_bit
        or $api_biu
      )
    )
}