rule FDMgr_c75d2 {
  

  strings:
    $addr   = "u.fdmpkg.org" fullword ascii
    $path_1 = "tmpd819is13" fullword ascii
    $path_2 = "tmpA81e4gVs" fullword ascii
    $str_1  = "0000000000000000DNSCACHEIP" fullword ascii

  condition:
    file_elf_header and ($addr or $str_1 or any of ($path_*))
}