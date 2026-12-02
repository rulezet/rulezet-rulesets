rule XProtect_MACOS_1c119be {
  meta:
    description = "MACOS.1c119be"

  strings:
    $a = "prepare_search"
    $b = "execute_search"
    $c = "getQueryPart"
    $d = "SearchPrefixes"
    $e = "IgnoreDomains"
    $f = "SearchesCloud"
    $g = "SearchesNetwork"
    $h = { 48 ?? 71 75 65 72 79 00 00 00 }
    $i = { 48 ?? 72 65 73 65 74 20 53 65 }
    $j = { 48 ?? 74 74 69 6e 67 73 00 }

  condition:
    filesize < 100KB and BINARYALERT_Macho_PRIVATE and 3 of them
}