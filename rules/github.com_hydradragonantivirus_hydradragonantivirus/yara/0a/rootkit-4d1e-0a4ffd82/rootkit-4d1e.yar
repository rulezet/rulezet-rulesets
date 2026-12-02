rule Rootkit_4d1e {
    
  strings:
        $ = "hide-control-chars" fullword ascii
    $ = "ignore-backups" fullword ascii
        $ = "abcdfgiklmnopqrstuw:xABCDFGI:LNQRST:UX178" fullword ascii

  condition:
    file_elf_header and all of them
}