rule Kowai_f06a {
    
  strings:
    $ = "KOWAI-BAdAsV" fullword ascii
    $ = "KOWAI-d" fullword ascii

  condition:
    file_elf_header and any of them
}