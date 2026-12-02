rule Mirai_4c36 {
    
  strings:
    $ = "%9s %3hu %255[^\n]" fullword ascii
    $ = "oanacroane" fullword ascii

  condition:
    file_elf_header and any of them
}