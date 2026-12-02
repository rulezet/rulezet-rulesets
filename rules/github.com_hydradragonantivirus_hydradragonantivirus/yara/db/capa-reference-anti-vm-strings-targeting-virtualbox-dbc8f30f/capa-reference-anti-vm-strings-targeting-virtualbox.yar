rule capa_reference_anti_VM_strings_targeting_VirtualBox: CAPA T1497_001 B0009 {
  meta:
    description  = "reference anti-VM strings targeting VirtualBox (converted from capa rule)"
    namespace    = "anti-analysis/anti-vm/vm-detection"
    author       = "michael.hunhoff@fireeye.com"
    scope        = "file"
    attack       = "Defense Evasion::Virtualization/Sandbox Evasion::System Checks [T1497.001]"
    mbc          = "Anti-Behavioral Analysis::Virtual Machine Detection [B0009]"
    references   = "https://github.com/LordNoteworthy/al-khaser/blob/master/al-khaser/AntiVM/VirtualBox.cpp"
    hash         = "al-khaser_x86.exe_"
    reference    = "This YARA rule converted from capa rule: https://github.com/fireeye/capa-rules/blob/master/anti-analysis/anti-vm/vm-detection/reference-anti-vm-strings-targeting-virtualbox.yml"
    date         = "2021-05-17"
    minimum_yara = "3.8"
    license      = "Apache-2.0 License"

  strings:
    $re_agy = /VBOX/ nocase ascii wide
    $re_agz = /VEN_VBOX/ nocase ascii wide
    $re_aha = /VirtualBox/ nocase ascii wide
    $re_ahb = /06\/23\/99/ nocase ascii wide
    $re_ahc = /HARDWARE\\ACPI\\DSDT\\VBOX__/ nocase ascii wide
    $re_ahd = /HARDWARE\\ACPI\\FADT\\VBOX__/ nocase ascii wide
    $re_ahe = /HARDWARE\\ACPI\\RSDT\\VBOX__/ nocase ascii wide
    $re_ahf = /SOFTWARE\\Oracle\\VirtualBox Guest Additions/ nocase ascii wide
    $re_ahg = /SYSTEM\\ControlSet001\\Services\\VBoxGuest/ nocase ascii wide
    $re_ahh = /SYSTEM\\ControlSet001\\Services\\VBoxMouse/ nocase ascii wide
    $re_ahi = /SYSTEM\\ControlSet001\\Services\\VBoxService/ nocase ascii wide
    $re_ahj = /SYSTEM\\ControlSet001\\Services\\VBoxSF/ nocase ascii wide
    $re_ahk = /SYSTEM\\ControlSet001\\Services\\VBoxVideo/ nocase ascii wide
    $re_ahl = /VBoxMouse.sys/ nocase ascii wide
    $re_ahm = /VBoxGuest.sys/ nocase ascii wide
    $re_ahn = /VBoxSF.sys/ nocase ascii wide
    $re_aho = /VBoxVideo.sys/ nocase ascii wide
    $re_ahp = /vboxdisp.dll/ nocase ascii wide
    $re_ahq = /vboxhook.dll/ nocase ascii wide
    $re_ahr = /vboxmrxnp.dll/ nocase ascii wide
    $re_ahs = /vboxogl.dll/ nocase ascii wide
    $re_aht = /vboxoglarrayspu.dll/ nocase ascii wide
    $re_ahu = /vboxoglcrutil.dll/ nocase ascii wide
    $re_ahv = /vboxoglerrorspu.dll/ nocase ascii wide
    $re_ahw = /vboxoglfeedbackspu.dll/ nocase ascii wide
    $re_ahx = /vboxoglpackspu.dll/ nocase ascii wide
    $re_ahy = /vboxoglpassthroughspu.dll/ nocase ascii wide
    $re_ahz = /vboxservice.exe/ nocase ascii wide
    $re_aia = /vboxtray.exe/ nocase ascii wide
    $re_aib = /VBoxControl.exe/ nocase ascii wide
    $re_aic = /oracle\\virtualbox guest additions\\/ nocase ascii wide
    $re_aid = /\\\\.\\VBoxMiniRdrDN/ nocase ascii wide
    $re_aie = /\\\\.\\VBoxGuest/ nocase ascii wide
    $re_aif = /\\\\.\\pipe\\VBoxMiniRdDN/ nocase ascii wide
    $re_aig = /\\\\.\\VBoxTrayIPC/ nocase ascii wide
    $re_aih = /\\\\.\\pipe\\VBoxTrayIPC/ nocase ascii wide
    $re_aii = /VBoxTrayToolWndClass/ nocase ascii wide
    $re_aij = /VBoxTrayToolWnd/ nocase ascii wide
    $re_aik = /vboxservice.exe/ nocase ascii wide
    $re_ail = /vboxtray.exe/ nocase ascii wide
    $re_aim = /vboxvideo/ nocase ascii wide
    $re_ain = /VBoxVideoW8/ nocase ascii wide
    $re_aio = /VBoxWddm/ nocase ascii wide
    $re_aip = /PCI\\VEN_80EE&DEV_CAFE/ nocase ascii wide
    $re_aiq = /82801FB/ nocase ascii wide
    $re_air = /82441FX/ nocase ascii wide
    $re_ais = /82371SB/ nocase ascii wide
    $re_ait = /OpenHCD/ nocase ascii wide
    $re_aiu = /ACPIBus_BUS_0/ nocase ascii wide
    $re_aiv = /PCI_BUS_0/ nocase ascii wide
    $re_aiw = /PNP_BUS_0/ nocase ascii wide
    $re_aix = /Oracle Corporation/ nocase ascii wide
    $re_aiy = /VBoxWdd/ nocase ascii wide
    $re_aiz = /VBoxS/ nocase ascii wide      $re_aja = /VBoxMouse/ nocase ascii wide      $re_ajb = /VBoxGuest/ nocase ascii wide      $re_ajc = /VBoxVBoxVBox/ nocase ascii wide
    $re_ajd = /innotek GmbH/ nocase ascii wide
    $re_aje = /drivers\\vboxdrv/ nocase ascii wide

  condition:
    capa_pe_file and
    (
      $re_agy
      or $re_agz
      or $re_aha
      or $re_ahb
      or $re_ahc
      or $re_ahd
      or $re_ahe
      or $re_ahf
      or $re_ahg
      or $re_ahh
      or $re_ahi
      or $re_ahj
      or $re_ahk
      or $re_ahl
      or $re_ahm
      or $re_ahn
      or $re_aho
      or $re_ahp
      or $re_ahq
      or $re_ahr
      or $re_ahs
      or $re_aht
      or $re_ahu
      or $re_ahv
      or $re_ahw
      or $re_ahx
      or $re_ahy
      or $re_ahz
      or $re_aia
      or $re_aib
      or $re_aic
      or $re_aid
      or $re_aie
      or $re_aif
      or $re_aig
      or $re_aih
      or $re_aii
      or $re_aij
      or $re_aik
      or $re_ail
      or $re_aim
      or $re_ain
      or $re_aio
      or $re_aip
      or $re_aiq
      or $re_air
      or $re_ais
      or $re_ait
      or $re_aiu
      or $re_aiv
      or $re_aiw
      or $re_aix
      or $re_aiy
      or $re_aiz
      or $re_aja
      or $re_ajb
      or $re_ajc
      or $re_ajd
      or $re_aje
    )
}