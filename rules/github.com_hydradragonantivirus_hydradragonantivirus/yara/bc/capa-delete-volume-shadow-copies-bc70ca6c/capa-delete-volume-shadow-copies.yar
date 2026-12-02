rule capa_delete_volume_shadow_copies: CAPA T1490 T1070_004 F0014_001 {
  meta:
    description  = "delete volume shadow copies (converted from capa rule)"
    namespace    = "impact/inhibit-system-recovery"
    author       = "moritz.raabe@fireeye.com"
    scope        = "function"
    attack       = "Impact::Inhibit System Recovery [T1490]"
    attack       = "Defense Evasion::Indicator Removal on Host::File Deletion [T1070.004]"
    mbc          = "Impact::Disk Content Wipe::Delete Shadow Drive [F0014.001]"
    hash         = "B87E9DD18A5533A09D3E48A7A1EFBCF6"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/impact/inhibit-system-recovery/delete-volume-shadow-copies.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_aaw = /vssadmin.\\\{,1000\\\} delete shadows/ nocase ascii wide
    $re_aax = /vssadmin.\\\{,1000\\\} resize shadowstorage/ nocase ascii wide
    $re_aay = /wmic.\\\{,1000\\\} shadowcopy delete/ nocase ascii wide

  condition:
    capa_pe_file and
    (
      $re_aaw
      or $re_aax
      or $re_aay
    )
}