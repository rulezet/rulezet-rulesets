rule Mirai_92a0 {
    
  strings:
    $ = "4r3s b0tn3t" fullword ascii

  condition:
    file_elf_header and any of them
}