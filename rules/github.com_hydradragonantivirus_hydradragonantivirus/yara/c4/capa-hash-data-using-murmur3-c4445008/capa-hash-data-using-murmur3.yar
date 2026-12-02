rule capa_hash_data_using_murmur3: CAPA C0030_001 {
  meta:
    description  = "hash data using murmur3 (converted from capa rule)"
    namespace    = "data-manipulation/hashing/murmur"
    author       = "william.ballenthin@fireeye.com"
    scope        = "function"
    mbc          = "Data::Non-Cryptographic Hash::MurmurHash [C0030.001]"
    references   = "https://github.com/aappleby/smhasher/blob/master/src/MurmurHash3.cpp"
    hash         = "c66172b12971a329f8d5ff01665f204b"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/data-manipulation/hashing/murmur/hash-data-using-murmur3.yml"
    comment      = "This rule is incomplete because a branch inside an Or-statement had an unsupported feature and was skipped => coverage is reduced compared to the original capa rule. This rule is incomplete because a branch inside an Or-statement had an unsupported feature and was skipped => coverage is reduced compared to the original capa rule. "
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $num_csh = { 6B CA EB 85 }      $num_csi = { 35 AE B2 C2 }      $num_csj = { CD 8C 55 ED D7 AF 51 FF }      $num_csk = { 53 EC 85 1A FE B9 CE C4 }      $num_csl = { 51 2D 9E CC }      $num_csm = { 93 35 87 1B }      $num_csn = { 1B 96 9B 23 }      $num_cso = { 89 97 0E AB }      $num_csp = { E5 4A B3 38 }      $num_csq = { 93 8B E3 A1 }      $num_csr = { D5 53 42 11 91 7B C3 87 }      $num_css = { 7F 93 45 27 43 AD F5 4C }  
  condition:
    capa_pe_file and
    (
      (
        $num_csh
        and $num_csi
      )
      or (
        $num_csj
        and $num_csk
      )
      or (
        $num_csl
        and $num_csm
      )
      or (
        $num_csn
        and $num_cso
        and $num_csp
        and $num_csq
      )
      or (
        $num_csr
        and $num_css
      )
    )
}