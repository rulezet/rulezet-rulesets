rule macos_adload_f {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $string_1  = "main.copyFile"
    $string_2  = "main.createPlist"
    $string_3  = "syscall.Recvmsg"
    $string_4  = "syscall.SendmsgN"
    $string_5  = "_sysctl"
    $string_6  = "_ioctl"
    $string_7  = "_execve"
    $string_8  = "_getuid"
    $string_9  = "_recvmsg"
    $string_10 = "_sendmsg"
    $string_11 = "_getgrgid_r"
    $string_12 = "_getgrnam_r"
    $string_13 = "_getpwnam_r"
    $string_14 = "_getpwuid_r"
    $string_15 = "can't scan type: chrome-extension_corrupt"
    $string_16 = "ExtensionInstallForcelist"
    $string_17 = "cfprefsd"
    $string_18 = "killallpanic"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 5MB and all of them
}