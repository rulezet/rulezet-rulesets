rule capa_hash_data_with_MD5: CAPA {
  meta:
    description  = "hash data with MD5 (converted from capa rule)"
    namespace    = "data-manipulation/hashing/md5"
    author       = "moritz.raabe@fireeye.com"
    scope        = "function"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/hash-data-with-md5.yml"
    capa_nursery = "True"
    comment      = "This rule is incomplete because a branch inside an Or-statement had an unsupported feature and was skipped => coverage is reduced compared to the original capa rule. "
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $num_ctr = { 01 23 45 67 }
    $num_cts = { 89 AB CD EF }
    $num_ctt = { FE DC BA 98 }
    $num_ctu = { 76 54 32 10 }
    $num_ctv = { F0 E1 D2 C3 }

  condition:
    capa_pe_file and
    (
      (
        $num_ctr
        and $num_cts
        and $num_ctt
        and $num_ctu
        and not $num_ctv
      )
    )
}