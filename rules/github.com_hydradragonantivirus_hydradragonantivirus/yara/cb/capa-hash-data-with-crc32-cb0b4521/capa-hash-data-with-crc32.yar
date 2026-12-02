rule capa_hash_data_with_CRC32: CAPA C0032_001 {
  meta:
    description  = "hash data with CRC32 (converted from capa rule)"
    namespace    = "data-manipulation/checksum/crc32"
    author       = "moritz.raabe@fireeye.com"
    scope        = "function"
    mbc          = "Data::Checksum::CRC32 [C0032.001]"
    hash         = "2D3EDC218A90F03089CC01715A9F047F"
    hash         = "7D28CB106CB54876B2A5C111724A07CD"
    hash         = "7EFF498DE13CC734262F87E6B3EF38AB"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/data-manipulation/checksum/crc32/hash-data-with-crc32.yml"
    comment      = "This rule is incomplete because a branch inside an Or-statement had an unsupported feature and was skipped => coverage is reduced compared to the original capa rule. This rule is incomplete because a branch inside an Or-statement had an unsupported feature and was skipped => coverage is reduced compared to the original capa rule. "
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_cru = /\bRtlComputeCrc32(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      $api_cru
    )
}