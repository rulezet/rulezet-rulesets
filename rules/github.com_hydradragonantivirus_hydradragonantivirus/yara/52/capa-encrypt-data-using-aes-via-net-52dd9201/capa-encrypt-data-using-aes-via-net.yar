rule capa_encrypt_data_using_AES_via__NET: CAPA T1027 E1027_m05 C0027_001 {
  meta:
    description  = "encrypt data using AES via .NET (converted from capa rule)"
    namespace    = "data-manipulation/encryption/aes"
    author       = "william.ballenthin@fireeye.com"
    scope        = "file"
    attack       = "Defense Evasion::Obfuscated Files or Information [T1027]"
    mbc          = "Defense Evasion::Obfuscated Files or Information::Encryption-Standard Algorithm [E1027.m05]"
    mbc          = "Cryptography::Encrypt Data::AES [C0027.001]"
    hash         = "b9f5bd514485fb06da39beff051b9fdc"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/data-manipulation/encryption/aes/encrypt-data-using-aes-via-net.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_awg = "RijndaelManaged" ascii wide
    $str_awh = "CryptoStream" ascii wide
    $str_awi = "System.Security.Cryptography" ascii wide

  condition:
    capa_pe_file and
    (
      $str_awg
      and $str_awh
      and $str_awi
    )
}