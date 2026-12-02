rule capa_hash_data_using_SHA256: CAPA DATA_MANIPULATION HASHING SHA256 FUNCTION C0029_003 {
  meta:
    description  = "hash data using SHA256 (converted from capa rule)"
    namespace    = "data-manipulation/hashing/sha256"
    author       = "moritz.raabe@fireeye.com"
    scope        = "function"
    mbc          = "Cryptography::Cryptographic Hash::SHA256 [C0029.003]"
    hash         = "C0CFFCF211035A839E28D542DE300298"
    hash         = "6CC148363200798A12091B97A17181A1"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/data-manipulation/hashing/sha256/hash-data-using-sha256.yml"
    date         = "2021-05-25"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $num_axt = { 67 E6 09 6A }
    $num_axu = { 85 AE 67 BB }
    $num_axv = { 72 F3 6E 3C }
    $num_axw = { 3A F5 4F A5 }
    $num_axx = { 7F 52 0E 51 }
    $num_axy = { 8C 68 05 9B }
    $num_axz = { AB D9 83 1F }
    $num_aya = { 19 CD E0 5B }

  condition:
    capa_pe_file and
    (
      $num_axt
      and $num_axu
      and $num_axv
      and $num_axw
      and $num_axx
      and $num_axy
      and $num_axz
      and $num_aya
    )
}