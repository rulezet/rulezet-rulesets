rule Meter_RevTCP {
      

  strings:
    $ = "AYPj)X" fullword ascii
    $ = "Wj#Xj" fullword ascii

  condition:
    file_elf_header and all of them
}