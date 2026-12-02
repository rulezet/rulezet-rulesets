rule capa_reference_anti_VM_strings_targeting_VMWare: CAPA T1497_001 B0009 {
  meta:
    description  = "reference anti-VM strings targeting VMWare (converted from capa rule)"
    namespace    = "anti-analysis/anti-vm/vm-detection"
    author       = "michael.hunhoff@fireeye.com"
    scope        = "file"
    attack       = "Defense Evasion::Virtualization/Sandbox Evasion::System Checks [T1497.001]"
    mbc          = "Anti-Behavioral Analysis::Virtual Machine Detection [B0009]"
    references   = "https://github.com/LordNoteworthy/al-khaser/blob/master/al-khaser/AntiVM/VMWare.cpp"
    hash         = "al-khaser_x86.exe_"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/anti-analysis/anti-vm/vm-detection/reference-anti-vm-strings-targeting-vmware.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_aei = /VMWare/ nocase ascii wide
    $re_aej = /VMTools/ nocase ascii wide
    $re_aek = /SOFTWARE\\VMware, Inc\.\\VMware Tools/ nocase ascii wide
    $re_ael = /vmnet.sys/ nocase ascii wide
    $re_aem = /vmmouse.sys/ nocase ascii wide
    $re_aen = /vmusb.sys/ nocase ascii wide
    $re_aeo = /vm3dmp.sys/ nocase ascii wide
    $re_aep = /vmci.sys/ nocase ascii wide
    $re_aeq = /vmhgfs.sys/ nocase ascii wide
    $re_aer = /vmmemctl.sys/ nocase ascii wide
    $re_aes = /vmx86.sys/ nocase ascii wide
    $re_aet = /vmrawdsk.sys/ nocase ascii wide
    $re_aeu = /vmusbmouse.sys/ nocase ascii wide
    $re_aev = /vmkdb.sys/ nocase ascii wide
    $re_aew = /vmnetuserif.sys/ nocase ascii wide
    $re_aex = /vmnetadapter.sys/ nocase ascii wide
    $re_aey = /\\\\.\\HGFS/ nocase ascii wide
    $re_aez = /\\\\.\\vmci/ nocase ascii wide
    $re_afa = /vmtoolsd.exe/ nocase ascii wide
    $re_afb = /vmwaretray.exe/ nocase ascii wide
    $re_afc = /vmwareuser.exe/ nocase ascii wide
    $re_afd = /VGAuthService.exe/ nocase ascii wide
    $re_afe = /vmacthlp.exe/ nocase ascii wide
    $re_aff = /vmci/ nocase ascii wide      $re_afg = /vmhgfs/ nocase ascii wide      $re_afh = /vmmouse/ nocase ascii wide
    $re_afi = /vmmemctl/ nocase ascii wide      $re_afj = /vmusb/ nocase ascii wide
    $re_afk = /vmusbmouse/ nocase ascii wide
    $re_afl = /vmx_svga/ nocase ascii wide
    $re_afm = /vmxnet/ nocase ascii wide
    $re_afn = /vmx86/ nocase ascii wide
    $re_afo = /VMwareVMware/ nocase ascii wide
    $re_afp = /vmGuestLib.dll/ nocase ascii wide

  condition:
    capa_pe_file and
    (
      $re_aei
      or $re_aej
      or $re_aek
      or $re_ael
      or $re_aem
      or $re_aen
      or $re_aeo
      or $re_aep
      or $re_aeq
      or $re_aer
      or $re_aes
      or $re_aet
      or $re_aeu
      or $re_aev
      or $re_aew
      or $re_aex
      or $re_aey
      or $re_aez
      or $re_afa
      or $re_afb
      or $re_afc
      or $re_afd
      or $re_afe
      or $re_aff
      or $re_afg
      or $re_afh
      or $re_afi
      or $re_afj
      or $re_afk
      or $re_afl
      or $re_afm
      or $re_afn
      or $re_afo
      or $re_afp
    )
}