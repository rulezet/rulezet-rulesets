rule macos_toydrop_a_agent_strings {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $stringA = "_GoKnuckles"
    $stringB = "_HearthI"
    $stringC = "_getNLS"
    $stringD = "_rrStr"

  condition:
    BINARYALERT_Macho_PRIVATE and (2 of them)
}