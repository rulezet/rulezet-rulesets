rule capa_reference_anti_VM_strings_targeting_Xen: CAPA T1497_001 B0009 {
  meta:
    description  = "reference anti-VM strings targeting Xen (converted from capa rule)"
    namespace    = "anti-analysis/anti-vm/vm-detection"
    author       = "michael.hunhoff@fireeye.com"
    scope        = "file"
    attack       = "Defense Evasion::Virtualization/Sandbox Evasion::System Checks [T1497.001]"
    mbc          = "Anti-Behavioral Analysis::Virtual Machine Detection [B0009]"
    references   = "https://github.com/LordNoteworthy/al-khaser/blob/master/al-khaser/AntiVM/Xen.cpp"
    hash         = "al-khaser_x86.exe_"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/anti-analysis/anti-vm/vm-detection/reference-anti-vm-strings-targeting-xen.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_ajj = /\bXen/ nocase ascii wide
    $re_ajk = /XenVMMXenVMM/ nocase ascii wide
    $re_ajl = /xenservice.exe/ nocase ascii wide
    $re_ajm = /XenVMMXenVMM/ nocase ascii wide
    $re_ajn = /HVM domU/ nocase ascii wide

  condition:
    capa_pe_file and
    (
      $re_ajj
      or $re_ajk
      or $re_ajl
      or $re_ajm
      or $re_ajn
    )
}