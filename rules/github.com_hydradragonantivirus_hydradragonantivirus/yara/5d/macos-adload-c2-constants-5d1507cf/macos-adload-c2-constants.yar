rule macos_adload_c2_constants {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $smc_header    = "smc100"
    $escape_string = { 20 0a 0d 09 0c 0b 00 }
    $arrow         = "-> "
    $m_parameter   = "m="

  condition:
    BINARYALERT_Macho_PRIVATE and (
      $smc_header and
      $escape_string and
      ($arrow or $m_parameter)
    )
}