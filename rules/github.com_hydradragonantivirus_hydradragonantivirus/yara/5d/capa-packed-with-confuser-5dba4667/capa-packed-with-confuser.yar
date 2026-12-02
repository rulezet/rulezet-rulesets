rule capa_packed_with_Confuser: CAPA T1027_002 F0001_009 {
  meta:
    description  = "packed with Confuser (converted from capa rule)"
    namespace    = "anti-analysis/packer/confuser"
    author       = "william.ballenthin@fireeye.com"
    scope        = "file"
    attack       = "Defense Evasion::Obfuscated Files or Information::Software Packing [T1027.002]"
    mbc          = "Anti-Static Analysis::Software Packing::Confuser [F0001.009]"
    hash         = "b9f5bd514485fb06da39beff051b9fdc"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/anti-analysis/packer/confuser/packed-with-confuser.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_adq = "ConfusedByAttribute" ascii wide

  condition:
    capa_pe_file and
    (
      $str_adq
    )
}