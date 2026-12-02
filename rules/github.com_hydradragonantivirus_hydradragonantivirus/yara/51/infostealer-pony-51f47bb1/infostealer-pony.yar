rule infostealer_pony {
  strings:
    $str_softx    = "Software\\SoftX.org\\FTPClient\\Sites" wide ascii
    $str_ftp_plus = "FTP++.Link\\shell\\open\\command" wide ascii
    $str_c2       = "gate.php" wide ascii

  condition:
    any of them and infostealer_xor_patterns
}