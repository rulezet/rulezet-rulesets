rule capa_check_for_windows_sandbox_via_device: CAPA T1497_001 B0009 {
  meta:
    description  = "check for windows sandbox via device (converted from capa rule)"
    namespace    = "anti-analysis/anti-vm/vm-detection"
    author       = "@_re_fox"
    scope        = "basic block"
    attack       = "Defense Evasion::Virtualization/Sandbox Evasion::System Checks [T1497.001]"
    mbc          = "Anti-Behavioral Analysis::Virtual Machine Detection [B0009]"
    references   = "https://github.com/LloydLabs/wsb-detect"
    hash         = "773290480d5445f11d3dc1b800728966"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/anti-analysis/anti-vm/vm-detection/check-for-windows-sandbox-via-device.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_afq = /\bCreateFile(A|W)?\b/ ascii wide
    $str_afr = "\\\\.\\GLOBALROOT\\device\\vmsmb" ascii wide

  condition:
    capa_pe_file and
    (
      $api_afq
      and $str_afr
    )
}