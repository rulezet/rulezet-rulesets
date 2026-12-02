rule macos_adload_fantacticmarch: dropper {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $kotlin_1 = "_krefs:kotlin"
    $kotlin_2 = "_kfun:kotlinx"

    $method_1 = "getVolumeInfo"
    $method_2 = "createProcess"
    $method_3 = "runCommand"
    $method_4 = "getDirectories"
    $method_5 = "writeBinary"
    $method_6 = "makeFileExecutable"

    $import_1 = "_gethostuuid"
    $import_2 = "_chmod"

    $strings_1 = "bash"
    $strings_2 = "volumes"
    $strings_3 = "executablePath"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 50000000 and all of ($kotlin*) and 4 of ($method*) and all of ($import*) and all of ($strings*)
}