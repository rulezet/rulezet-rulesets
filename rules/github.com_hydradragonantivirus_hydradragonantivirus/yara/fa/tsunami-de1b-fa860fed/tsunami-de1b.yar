rule Tsunami_de1b {
      
  strings:
    $ = "Tsunami successfully deployed!" ascii
    $ = ".tsunami -l .t -g" fullword ascii

  condition:
    file_elf_header and any of them
}