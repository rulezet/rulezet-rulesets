rule capa_hash_data_using_SHA1: CAPA C0029_002 {
  meta:
    description  = "hash data using SHA1 (converted from capa rule)"
    namespace    = "data-manipulation/hashing/sha1"
    author       = "moritz.raabe@fireeye.com"
    scope        = "function"
    mbc          = "Cryptography::Cryptographic Hash::SHA1 [C0029.002]"
    hash         = "D063B1804E8D2BB26BD2E097141C1BBC"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/data-manipulation/hashing/sha1/hash-data-using-sha1.yml"
    comment      = "This rule is incomplete because a branch inside an Or-statement had an unsupported feature and was skipped => coverage is reduced compared to the original capa rule. "
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $num_crv = { 01 23 45 67 }
    $num_crw = { 89 AB CD EF }
    $num_crx = { FE DC BA 98 }
    $num_cry = { 76 54 32 10 }
    $num_crz = { F0 E1 D2 C3 }

  condition:
    capa_pe_file and
    (
      (
        $num_crv
        and $num_crw
        and $num_crx
        and $num_cry
        and $num_crz
      )
    )
}