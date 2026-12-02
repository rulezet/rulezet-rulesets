rule capa_encrypt_data_using_RC6: CAPA T1027 E1027_m05 C0027_010 {
  meta:
    description  = "encrypt data using RC6 (converted from capa rule)"
    namespace    = "data-manipulation/encryption/rc6"
    author       = "william.ballenthin@fireeye.com"
    scope        = "function"
    attack       = "Defense Evasion::Obfuscated Files or Information [T1027]"
    mbc          = "Defense Evasion::Obfuscated Files or Information::Encryption-Standard Algorithm [E1027.m05]"
    mbc          = "Cryptography::Encrypt Data::RC6 [C0027.010]"
    hash         = "D87BA0BFCE1CDB17FD243B8B1D247E88"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/data-manipulation/encryption/rc6/encrypt-data-using-rc6.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $num_avd = { 63 51 E1 B7 }
    $num_ave = { B9 79 37 9E }
    $num_avf = { 47 86 C8 61 }

  condition:
    capa_pe_file and
    (
      $num_avd
      and (
        $num_ave
        or $num_avf
      )
    )
}