rule capa_reference_anti_VM_strings_targeting_Parallels: CAPA T1497_001 B0009 {
  meta:
    description  = "reference anti-VM strings targeting Parallels (converted from capa rule)"
    namespace    = "anti-analysis/anti-vm/vm-detection"
    author       = "michael.hunhoff@fireeye.com"
    scope        = "file"
    attack       = "Defense Evasion::Virtualization/Sandbox Evasion::System Checks [T1497.001]"
    mbc          = "Anti-Behavioral Analysis::Virtual Machine Detection [B0009]"
    references   = "https://github.com/LordNoteworthy/al-khaser/blob/master/al-khaser/AntiVM/Parallels.cpp"
    hash         = "al-khaser_x86.exe_"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/anti-analysis/anti-vm/vm-detection/reference-anti-vm-strings-targeting-parallels.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_agu = /Parallels/ nocase ascii wide
    $re_agv = /prl_cc.exe/ nocase ascii wide
    $re_agw = /prl_tools.exe/ nocase ascii wide
    $re_agx = /prl hyperv/ nocase ascii wide

  condition:
    capa_pe_file and
    (
      $re_agu
      or $re_agv
      or $re_agw
      or $re_agx
    )
}