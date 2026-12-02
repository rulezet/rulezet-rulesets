rule Connecticoin_Generic {
    
  strings:
    $ = "connecticoin.org" fullword ascii nocase
    $ = "Connecticoin-Qt" fullword ascii

  condition:
    file_elf_header and all of them
}