rule macos_biter_b_dropper: adware {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $import_1 = "\x00_getsectiondata\x00"
    $import_2 = "\x00_pthread_getspecific\x00"
    $import_3 = "\x00_pthread_key_create\x00"
    $import_4 = "\x00_sigaction\x00"

    $bytes1 = { 48 89 ?? ?? BA ?? 00 00 00 B8 ?? 00 00 00 EB ?? 66 0F 1F ?? 00 00 00 00 00 48 83 C0 ?? 89 CA 48 ?? ?? ?? ?? 00 74 ?? 42 30 54 ?? ?? 83 C2 ?? }

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 1MB and all of ($import*) and all of ($bytes*)
}