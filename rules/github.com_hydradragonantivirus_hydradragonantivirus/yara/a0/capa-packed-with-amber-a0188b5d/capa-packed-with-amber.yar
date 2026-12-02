rule capa_packed_with_amber: CAPA T1027_002 F0001 {
  meta:
    description  = "packed with amber (converted from capa rule)"
    namespace    = "anti-analysis/packer/amber"
    author       = "john.gorman@fireeye.com"
    scope        = "file"
    attack       = "Defense Evasion::Obfuscated Files or Information::Software Packing [T1027.002]"
    mbc          = "Anti-Static Analysis::Software Packing [F0001]"
    references   = "https://github.com/EgeBalci/amber"
    hash         = "bb7922d368a9a9c8d981837b5ad988f1"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/anti-analysis/packer/amber/packed-with-amber.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_adr = "Amber - Reflective PE Packer" ascii wide

  condition:
    capa_pe_file and
    (
      $str_adr
    )
}