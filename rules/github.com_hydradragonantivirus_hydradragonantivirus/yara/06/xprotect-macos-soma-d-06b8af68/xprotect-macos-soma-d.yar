rule XProtect_MACOS_SOMA_D {
  meta:
    description = "MACOS.SOMA.D"

  strings:
    $a01   = "Cookies.binarycookies"
    $a02   = "Web Data"
    $a03   = "Login Data"
    $a04   = "cookies.sqlite"
    $a05   = "formhistory.sqlite"
    $a06   = "key4.db"
    $a07   = "logins.json"
    $a08   = "find-generic-password"
    $a09   = "authonly"
    $a10   = "osascript"
    $a11   = "system_profiler"
    $a12   = "SPSoftwareDataType"
    $a13   = "SPHardwareDataType"
    $a14   = "SPDisplaysDataType"
    $b1    = { (6f | 4f) (6f | 4f) (6b | 4b) (6a | 4a) (6c | 4c) (62 | 42) (6b | 4b) (69 | 49) (69 | 49) (6a | 4a) (69 | 49) (6e | 4e) (68 | 48) (70 | 50) (6d | 4d) (6e | 4e) (6a | 4a) (66 | 46) (66 | 46) (63 | 43) (6f | 4f) (66 | 46) (6a | 4a) (6f | 4f) (6e | 4e) (62 | 42) (66 | 46) (62 | 42) (67 | 47) (61 | 41) (6f | 4f) (63 | 43) }
    $b1_64 = "b29ramxia2lpamluaHBtbmpmZmNvZmpvbmJmYmdhb2M="
    $b2    = { (63 | 43) (67 | 47) (65 | 45) (65 | 45) (6f | 4f) (64 | 44) (70 | 50) (66 | 46) (61 | 41) (67 | 47) (6a | 4a) (63 | 43) (65 | 45) (65 | 45) (66 | 46) (69 | 49) (65 | 45) (66 | 46) (6c | 4c) (6d | 4d) (64 | 44) (66 | 46) (70 | 50) (68 | 48) (70 | 50) (6c | 4c) (6b | 4b) (65 | 45) (6e | 4e) (6c | 4c) (66 | 46) (6b | 4b) }
    $b2_64 = "Y2dlZW9kcGZhZ2pjZWVmaWVmbG1kZnBocGxrZW5sZms="
    $b3    = { (68 | 48) (6e | 4e) (68 | 48) (6f | 4f) (62 | 42) (6a | 4a) (6d | 4d) (63 | 43) (69 | 49) (62 | 42) (63 | 43) (68 | 48) (6e | 4e) (6d | 4d) (67 | 47) (6c | 4c) (66 | 46) (62 | 42) (6c | 4c) (64 | 44) (62 | 42) (66 | 46) (61 | 41) (62 | 42) (63 | 43) (67 | 47) (61 | 41) (6b | 4b) (6e | 4e) (6c | 4c) (6b | 4b) (6a | 4a) }
    $b3_64 = "aG5ob2JqbWNpYmNobm1nbGZibGRiZmFiY2dha25sa2o="
    $b4    = { (62 | 42) (63 | 43) (6f | 4f) (70 | 50) (67 | 47) (63 | 43) (68 | 48) (68 | 48) (6f | 4f) (6a | 4a) (6d | 4d) (67 | 47) (67 | 47) (6d | 4d) (66 | 46) (66 | 46) (69 | 49) (6c | 4c) (70 | 50) (6c | 4c) (6d | 4d) (62 | 42) (64 | 44) (69 | 49) (63 | 43) (67 | 47) (61 | 41) (69 | 49) (68 | 48) (6c | 4c) (6b | 4b) (70 | 50) }
    $b4_64 = "YmNvcGdjaGhvam1nZ21mZmlscGxtYmRpY2dhaWhsa3A="
    $b5    = { (68 | 48) (6d | 4d) (65 | 45) (6f | 4f) (62 | 42) (6e | 4e) (66 | 46) (6e | 4e) (66 | 46) (63 | 43) (6d | 4d) (64 | 44) (6b | 4b) (64 | 44) (63 | 43) (6d | 4d) (6c | 4c) (62 | 42) (6c | 4c) (67 | 47) (61 | 41) (67 | 47) (6d | 4d) (66 | 46) (70 | 50) (66 | 46) (62 | 42) (6f | 4f) (69 | 49) (65 | 45) (61 | 41) (66 | 46) }
    $b5_64 = "aG1lb2JuZm5mY21ka2RjbWxibGdhZ21mcGZib2llYWY="
    $b6    = { (6e | 4e) (6b | 4b) (62 | 42) (69 | 49) (68 | 48) (66 | 46) (62 | 42) (65 | 45) (6f | 4f) (67 | 47) (61 | 41) (65 | 45) (61 | 41) (6f | 4f) (65 | 45) (68 | 48) (6c | 4c) (65 | 45) (66 | 46) (6e | 4e) (6b | 4b) (6f | 4f) (64 | 44) (62 | 42) (65 | 45) (66 | 46) (67 | 47) (70 | 50) (67 | 47) (6b | 4b) (6e | 4e) (6e | 4e) }
    $b6_64 = "bmtiaWhmYmVvZ2FlYW9laGxlZm5rb2RiZWZncGdrbm4="

  condition:
    BINARYALERT_Macho_PRIVATE and 3 of ($a*) and 3 of ($b*) and filesize < 200MB
}