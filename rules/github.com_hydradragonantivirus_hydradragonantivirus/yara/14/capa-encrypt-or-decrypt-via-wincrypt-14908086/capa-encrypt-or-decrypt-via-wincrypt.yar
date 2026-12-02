rule capa_encrypt_or_decrypt_via_WinCrypt: CAPA DATA_MANIPULATION ENCRYPTION FUNCTION T1027 C0031 C0027 {
  meta:
    description  = "encrypt or decrypt via WinCrypt (converted from capa rule)"
    namespace    = "data-manipulation/encryption"
    author       = "moritz.raabe@fireeye.com"
    scope        = "function"
    attack       = "Defense Evasion::Obfuscated Files or Information [T1027]"
    mbc          = "Cryptography::Decrypt Data [C0031]"
    mbc          = "Cryptography::Encrypt Data [C0027]"
    hash         = "A45E377DBB98A6B44FD4034BC3FFF9B0"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/data-manipulation/encryption/encrypt-or-decrypt-via-wincrypt.yml"
    date         = "2021-05-25"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_atw = /\bCryptEncrypt(A|W)?\b/ ascii wide
    $api_atx = /\bCryptDecrypt(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      (
        $api_atw
        or $api_atx
      )
    )
}