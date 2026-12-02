rule capa_reference_anti_VM_strings: CAPA T1497_001 B0009 {
  meta:
    description  = "reference anti-VM strings (converted from capa rule)"
    namespace    = "anti-analysis/anti-vm/vm-detection"
    author       = "moritz.raabe@fireeye.com"
    scope        = "file"
    attack       = "Defense Evasion::Virtualization/Sandbox Evasion::System Checks [T1497.001]"
    mbc          = "Anti-Behavioral Analysis::Virtual Machine Detection [B0009]"
    references   = "https://github.com/ctxis/CAPE/blob/master/modules/signatures/antivm_*"
    references   = "https://github.com/LordNoteworthy/al-khaser/blob/master/al-khaser/AntiVM/Generic.cpp"
    hash         = "Practical Malware Analysis Lab 17-02.dll_"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/anti-analysis/anti-vm/vm-detection/reference-anti-vm-strings.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_ajo = /HARDWARE\\ACPI\\(DSDT|FADT|RSDT)\\BOCHS/ nocase ascii wide
    $re_ajp = /HARDWARE\\DESCRIPTION\\System\\(SystemBiosVersion|VideoBiosVersion)/ nocase ascii wide
    $re_ajq = /HARDWARE\\DESCRIPTION\\System\\CentralProcessor/ nocase ascii wide
    $re_ajr = /HARDWARE\\DEVICEMAP\\Scsi\\Scsi Port 0\\Scsi Bus 0\\Target Id 0\\Logical Unit Id 0/ nocase ascii wide
    $re_ajs = /SYSTEM\\(CurrentControlSet|ControlSet001)\\Enum\\IDE/ nocase ascii wide
    $re_ajt = /SYSTEM\\(CurrentControlSet|ControlSet001)\\Services\\Disk\\Enum\\/ nocase ascii wide
    $re_aju = /SYSTEM\\(CurrentControlSet|ControlSet001)\\Control\\SystemInformation\\SystemManufacturer/ nocase ascii wide
    $re_ajv = /A M I/ nocase ascii wide
    $re_ajw = /Hyper-V/ nocase ascii wide
    $re_ajx = /Kernel-VMDetection-Private/ nocase ascii wide
    $re_ajy = /KVMKVMKVM/ nocase ascii wide      $re_ajz = /Microsoft Hv/ nocase ascii wide      $re_aka = /avghookx.dll/ nocase ascii wide      $re_akb = /avghooka.dll/ nocase ascii wide      $re_akc = /snxhk.dll/ nocase ascii wide      $re_akd = /pstorec.dll/ nocase ascii wide      $re_ake = /vmcheck.dll/ nocase ascii wide      $re_akf = /wpespy.dll/ nocase ascii wide      $re_akg = /cmdvrt64.dll/ nocase ascii wide      $re_akh = /cmdvrt32.dll/ nocase ascii wide      $re_aki = /sample.exe/ nocase ascii wide
    $re_akj = /bot.exe/ nocase ascii wide
    $re_akk = /sandbox.exe/ nocase ascii wide
    $re_akl = /malware.exe/ nocase ascii wide
    $re_akm = /test.exe/ nocase ascii wide
    $re_akn = /klavme.exe/ nocase ascii wide
    $re_ako = /myapp.exe/ nocase ascii wide
    $re_akp = /testapp.exe/ nocase ascii wide

  condition:
    capa_pe_file and
    (
      $re_ajo
      or $re_ajp
      or $re_ajq
      or $re_ajr
      or $re_ajs
      or $re_ajt
      or $re_aju
      or $re_ajv
      or $re_ajw
      or $re_ajx
      or $re_ajy
      or $re_ajz
      or $re_aka
      or $re_akb
      or $re_akc
      or $re_akd
      or $re_ake
      or $re_akf
      or $re_akg
      or $re_akh
      or $re_aki
      or $re_akj
      or $re_akk
      or $re_akl
      or $re_akm
      or $re_akn
      or $re_ako
      or $re_akp
    )
}