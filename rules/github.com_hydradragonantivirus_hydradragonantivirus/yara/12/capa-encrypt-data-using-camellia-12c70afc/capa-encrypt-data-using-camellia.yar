rule capa_encrypt_data_using_Camellia: CAPA T1027 E1027_m05 C0027_003 {
  meta:
    description  = "encrypt data using Camellia (converted from capa rule)"
    namespace    = "data-manipulation/encryption/camellia"
    author       = "@_re_fox"
    scope        = "basic block"
    attack       = "Defense Evasion::Obfuscated Files or Information [T1027]"
    mbc          = "Defense Evasion::Obfuscated Files or Information::Encryption-Standard Algorithm [E1027.m05]"
    mbc          = "Cryptography::Encrypt Data::Camellia [C0027.003]"
    hash         = "0761142efbda6c4b1e801223de723578"
    hash         = "112f9f0e8d349858a80dd8c14190e620"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/data-manipulation/encryption/camellia/encrypt-data-using-camellia.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $aua     = { 00 70 70 70 00 82 82 82 00 2C 2C 2C 00 EC EC EC 00 B3 B3 B3 00 27 27 27 00 C0 C0 C0 00 E5 E5 E5 00 E4 E4 E4 00 85 85 85 00 57 57 57 00 35 35 35 00 EA EA EA 00 0C 0C 0C 00 AE AE AE 00 41 41 41 00 23 23 23 00 EF EF EF 00 6B 6B 6B 00 93 93 93 00 45 45 45 00 19 19 19 00 A5 A5 A5 00 21 21 21 00 ED ED ED 00 0E 0E 0E 00 4F 4F 4F 00 4E 4E 4E 00 1D 1D 1D 00 65 65 65 00 92 92 92 00 BD BD BD 00 86 86 86 00 B8 B8 B8 00 AF AF AF 00 8F 8F 8F 00 7C 7C 7C 00 EB EB EB 00 1F 1F 1F 00 CE CE CE 00 3E 3E 3E 00 30 30 30 00 DC DC }      $aub     = { E0 E0 E0 00 05 05 05 00 58 58 58 00 D9 D9 D9 00 67 67 67 00 4E 4E 4E 00 81 81 81 00 CB CB CB 00 C9 C9 C9 00 0B 0B 0B 00 AE AE AE 00 6A 6A 6A 00 D5 D5 D5 00 18 18 18 00 5D 5D 5D 00 82 82 82 00 46 46 46 00 DF DF DF 00 D6 D6 D6 00 27 27 27 00 8A 8A 8A 00 32 32 32 00 4B 4B 4B 00 42 42 42 00 DB DB DB 00 1C 1C 1C 00 9E 9E 9E 00 9C 9C 9C 00 3A 3A 3A 00 CA CA CA 00 25 25 25 00 7B 7B 7B 00 0D 0D 0D 00 71 71 71 00 5F 5F 5F 00 1F 1F 1F 00 F8 F8 F8 00 D7 D7 D7 00 3E 3E 3E 00 9D 9D 9D 00 7C 7C 7C 00 60 60 60 00 B9 B9 B9 }      $auc     = { 38 38 00 38 41 41 00 41 16 16 00 16 76 76 00 76 D9 D9 00 D9 93 93 00 93 60 60 00 60 F2 F2 00 F2 72 72 00 72 C2 C2 00 C2 AB AB 00 AB 9A 9A 00 9A 75 75 00 75 06 06 00 06 57 57 00 57 A0 A0 00 A0 91 91 00 91 F7 F7 00 F7 B5 B5 00 B5 C9 C9 00 C9 A2 A2 00 A2 8C 8C 00 8C D2 D2 00 D2 90 90 00 90 F6 F6 00 F6 07 07 00 07 A7 A7 00 A7 27 27 00 27 8E 8E 00 8E B2 B2 00 B2 49 49 00 49 DE DE 00 DE 43 43 00 43 5C 5C 00 5C D7 D7 00 D7 C7 C7 00 C7 3E 3E 00 3E F5 F5 00 F5 8F 8F 00 8F 67 67 00 67 1F 1F 00 1F 18 18 00 18 6E 6E 00 }      $aud     = { 70 00 70 70 2C 00 2C 2C B3 00 B3 B3 C0 00 C0 C0 E4 00 E4 E4 57 00 57 57 EA 00 EA EA AE 00 AE AE 23 00 23 23 6B 00 6B 6B 45 00 45 45 A5 00 A5 A5 ED 00 ED ED 4F 00 4F 4F 1D 00 1D 1D 92 00 92 92 86 00 86 86 AF 00 AF AF 7C 00 7C 7C 1F 00 1F 1F 3E 00 3E 3E DC 00 DC DC 5E 00 5E 5E 0B 00 0B 0B A6 00 A6 A6 39 00 39 39 D5 00 D5 D5 5D 00 5D 5D D9 00 D9 D9 5A 00 5A 5A 51 00 51 51 6C 00 6C 6C 8B 00 8B 8B 9A 00 9A 9A FB 00 FB FB B0 00 B0 B0 74 00 74 74 2B 00 2B 2B F0 00 F0 F0 84 00 84 84 DF 00 DF DF CB 00 CB CB 34 00 34 }      $aue     = { 70 82 2C EC B3 27 C0 E5 E4 85 57 35 EA 0C AE 41 23 EF 6B 93 45 19 A5 21 ED 0E 4F 4E 1D 65 92 BD 86 B8 AF 8F 7C EB 1F CE 3E 30 DC 5F 5E C5 0B 1A A6 E1 39 CA D5 47 5D 3D D9 01 5A D6 51 56 6C 4D 8B 0D 9A 66 FB CC B0 2D 74 12 2B 20 F0 B1 84 99 DF 4C CB C2 34 7E 76 05 6D B7 A9 31 D1 17 04 D7 14 58 3A 61 DE 1B 11 1C 32 0F 9C 16 53 18 F2 22 FE 44 CF B2 C3 B5 7A 91 24 08 E8 A8 60 FC 69 50 AA D0 A0 7D A1 89 62 97 54 5B 1E 95 E0 FF 64 D2 10 C4 00 48 A3 F7 75 DB 8A 03 E6 DA 09 3F DD 94 87 5C 83 02 CD 4A 90 33 73 67 F6 F3 9D 7F BF E2 52 9B D8 26 C8 37 C6 3B 81 96 6F 4B 13 BE 63 2E E9 79 A7 8C 9F 6E BC 8E 29 F5 F9 B6 2F FD B4 59 78 98 06 6A E7 46 71 BA D4 25 AB 42 88 A2 8D FA 72 07 B9 55 F8 EE AC 0A 36 49 2A 68 3C 38 F1 A4 40 28 D3 7B BB C9 43 C1 15 E3 AD F4 77 C7 80 9E }      $num_auf = { 8B 90 CC 3B }      $num_aug = { 7F 66 9E A0 }      $num_auh = { B2 73 AA 4C }      $num_aui = { 58 E8 7A B6 }      $num_auj = { 2F 37 EF C6 }      $num_auk = { BE 82 4F E9 }      $num_aul = { A5 53 FF 54 }      $num_aum = { 1C 6F D3 F1 }      $num_aun = { FA 27 E5 10 }      $num_auo = { 1D 2D 68 DE }      $num_aup = { C2 88 56 B0 }      $num_auq = { FD C1 E6 B3 }      $aur     = { 8B 90 CC 3B 7F 66 9E A0 }      $aus     = { B2 73 AA 4C 58 E8 7A B6 }      $aut     = { BE 82 4F E9 2F 37 EF C6 }      $auu     = { 1C 6F D3 F1 A5 53 FF 54 }      $auv     = { 1D 2D 68 DE FA 27 E5 10 }      $auw     = { FD C1 E6 B3 C2 88 56 B0 }      $re_aux  = /A09E667F3BCC908B/ nocase ascii wide      $str_auy = "/B67AE8584CAA73B" ascii wide      $re_auz  = /C6EF372FE94F82BE/ nocase ascii wide      $re_ava  = /54FF53A5F1D36F1C/ nocase ascii wide      $re_avb  = /10E527FADE682D1D/ nocase ascii wide      $re_avc  = /B05688C2B3E6C1FD/ nocase ascii wide  
  condition:
    capa_pe_file and
    (
      $aua
      or $aub
      or $auc
      or $aud
      or $aue
      or (
        (
          $num_auf
          and $num_aug
          and $num_auh
          and $num_aui
          and $num_auj
          and $num_auk
          and $num_aul
          and $num_aum
          and $num_aun
          and $num_auo
          and $num_aup
          and $num_auq
        )
        or (
          $aur
          and $aus
          and $aut
          and $auu
          and $auv
          and $auw
        )
        or (
          $re_aux
          and $str_auy
          and $re_auz
          and $re_ava
          and $re_avb
          and $re_avc
        )
      )
    )
}