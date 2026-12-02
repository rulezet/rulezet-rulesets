rule XProtect_MACOS_9a3e9ed {
  meta:
    description = "MACOS.9a3e9ed"

  strings:
    $a1  = { 55 48 89 e5 [0-2] 83 ff 7? 77 3? 89 f8 48 8d 0d ?? 2? 00 00 48 63 04 81 48 01 c8 ff e0 bf 09 00 00 00 e8 ?d 7? 00 00 [30-40] 31 (db | c0) }
    $a2  = { f4 4f be a9 fd 7b 01 a9 fd 43 00 91 1f dc 01 71 08 ?? ?? 54 [0-30] 20 01 80 52 }
    $a3  = "_get_updater_cstr_const"
    $b1  = "{searchTH"
    $b2  = ".mycoupoH"
    $b3  = "nsmartsmH"
    $b4  = "prudenseH"
    $b5  = "_SMJobSubmit"
    $b6  = "_kSMDomainSystemLaunchd"
    $b7  = "IOPlatformSerialNumber"
    $b8  = "yougotupdated"
    $b9  = "-method=run"
    $b10 = "retrieveMachineId"
    $b11 = "runAppleScript"
    $b12 = "modifyUserDefaults"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 500KB and ((2 of ($a*)) or (5 of ($b*)))
}