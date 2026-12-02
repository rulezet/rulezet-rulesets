rule capa_check_for_microsoft_office_emulation: CAPA T1497_001 B0007_005 {
  meta:
    description  = "check for microsoft office emulation (converted from capa rule)"
    namespace    = "anti-analysis/anti-vm/vm-detection"
    author       = "@_re_fox"
    scope        = "function"
    attack       = "Defense Evasion::Virtualization/Sandbox Evasion::System Checks [T1497.001]"
    mbc          = "Anti-Behavioral Analysis::Virtual Machine Detection::Product Key/ID Testing [B0007.005]"
    references   = "https://github.com/LloydLabs/wsb-detect"
    hash         = "773290480d5445f11d3dc1b800728966"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/anti-analysis/anti-vm/vm-detection/check-for-microsoft-office-emulation.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_afs  = /OfficePackagesForWDAG/ ascii wide
    $api_aft = /\bGetWindowsDirectory(A|W)?\b/ ascii wide

  condition:
    capa_pe_file and
    (
      $re_afs
      and $api_aft
    )
}