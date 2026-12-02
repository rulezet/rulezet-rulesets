rule capa_check_license_value: CAPA T1497_001 {
  meta:
    description  = "check license value (converted from capa rule)"
    namespace    = "anti-analysis/anti-vm/vm-detection"
    author       = "michael.hunhoff@fireeye.com"
    scope        = "function"
    attack       = "Defense Evasion::Virtualization/Sandbox Evasion::System Checks [T1497.001]"
    references   = "https://github.com/LordNoteworthy/al-khaser/blob/master/al-khaser/AntiVM/Generic.cpp#L1224"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/nursery/check-license-value.yml"
    capa_nursery = "True"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $api_bhm = /\bNtQueryLicenseValue(A|W)?\b/ ascii wide
    $str_bhn = "Kernel-VMDetection-Private" ascii wide

  condition:
    capa_pe_file and
    (
      $api_bhm
      and $str_bhn
    )
}