rule executable_win_transposed {
  meta:
    is_exe    = true
    type      = "win-tp"
    revision  = "100"
    rank      = 10
    date      = "July 29 2015"
    desc      = "Transposition cipher"
    author    = "@tylabs"
    copyright = "QuickSand.io 2015"
    tlp       = "green"

  strings:
    $s1 = "hTsip orrgmac naon tebr nui  nOD Somed"  
  condition:
    1 of them and not executable_win_pe_transposed
}