rule RacismNet_41fa {
    
  strings:
    $ = "RacismNet9" fullword ascii
    $ = "BOTKILL" fullword ascii

  condition:
    file_elf_header and all of them
}