rule capa_hash_data_using_SHA224: CAPA DATA_MANIPULATION HASHING SHA224 FUNCTION C0029_004 {
  meta:
    description  = "hash data using SHA224 (converted from capa rule)"
    namespace    = "data-manipulation/hashing/sha224"
    author       = "moritz.raabe@fireeye.com"
    scope        = "function"
    mbc          = "Cryptography::Cryptographic Hash::SHA224 [C0029.004]"
    hash         = "6CC148363200798A12091B97A17181A1"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/data-manipulation/hashing/sha224/hash-data-using-sha224.yml"
    date         = "2021-05-25"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $num_ayz = { D8 9E 05 C1 }
    $num_aza = { 07 D5 7C 36 }
    $num_azb = { 17 DD 70 30 }
    $num_azc = { 39 59 0E F7 }
    $num_azd = { 31 0B C0 FF }
    $num_aze = { 11 15 58 68 }
    $num_azf = { A7 8F F9 64 }
    $num_azg = { A4 4F FA BE }

  condition:
    capa_pe_file and
    (
      $num_ayz
      and $num_aza
      and $num_azb
      and $num_azc
      and $num_azd
      and $num_aze
      and $num_azf
      and $num_azg
    )
}