rule Mirai_9c77 {
    
  strings:
    $ = "31mip:%s" ascii

  condition:
    file_elf_header and any of them
}