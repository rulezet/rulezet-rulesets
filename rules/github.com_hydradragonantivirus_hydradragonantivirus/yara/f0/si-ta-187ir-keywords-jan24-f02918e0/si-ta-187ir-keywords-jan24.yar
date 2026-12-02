rule SI_TA_187ir_Keywords_Jan24 {
  meta:
    version      = "1.0"
    date         = "2024-01-30"
    modified     = "2024-01-31"
    status       = "RELEASED"
    sharing      = "TLP:CLEAR"
    source       = "SECUINFRA Falcon Team"
    author       = "Marius Genheimer @ Falcon Team"
    description  = "Detects artifacts of the threat actor '187ir' in modified qBit Stealer binaries"
    category     = "INFO"
    actor_type   = "CRIMEWARE"
    reference    = "https://twitter.com/1ZRR4H/status/1751656174515098023"
    hash         = "874ac477ea85e1a813ed167f326713c26018d9b2d649099148de7f9e7a163b23"
    minimum_yara = "2.0.0"

  strings:
    $s_1 = "XFiltr8" ascii wide
    $s_2 = "187ir" fullword ascii wide

  condition:
    SI_MAL_qBitStealer_Jan24
    and any of ($s_*)
}