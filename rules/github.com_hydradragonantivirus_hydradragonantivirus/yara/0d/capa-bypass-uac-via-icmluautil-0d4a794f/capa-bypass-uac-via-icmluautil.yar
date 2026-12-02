rule capa_bypass_UAC_via_ICMLuaUtil: CAPA T1548_002 {
  meta:
    description  = "bypass UAC via ICMLuaUtil (converted from capa rule)"
    namespace    = "host-interaction/uac/bypass"
    author       = "anamaria.martinezgom@fireeye.com"
    scope        = "function"
    attack       = "Defense Evasion::Abuse Elevation Control Mechanism::Bypass User Access Control [T1548.002]"
    references   = "https://gist.github.com/hfiref0x/196af729106b780db1c73428b5a5d68d"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/bypass-uac-via-icmluautil.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $str_bho = "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}" ascii wide
    $bhp     = { F9 C7 5F 3E 51 9A 67 43 90 63 A1 20 24 4F BE C7 }      $str_bhq = "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}" ascii wide

  condition:
    capa_pe_file and
    (
      (
        $str_bho
        or $bhp
      )
      and $str_bhq
    )
}