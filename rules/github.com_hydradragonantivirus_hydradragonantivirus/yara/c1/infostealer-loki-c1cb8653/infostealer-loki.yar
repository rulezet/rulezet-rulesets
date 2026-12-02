rule infostealer_loki {
  strings:
    $str_builder = "fuckav.ru" nocase wide ascii
    $str_cyb_fox = "%s\\8pecxstudios\\Cyberfox\\profiles.ini" wide ascii
    $str_c2      = "fre.php" wide ascii

  condition:
    any of them and infostealer_xor_patterns
}