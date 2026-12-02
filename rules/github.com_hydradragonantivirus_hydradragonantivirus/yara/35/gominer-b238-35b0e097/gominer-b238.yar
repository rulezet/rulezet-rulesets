rule GoMiner_b238 {
      
  strings:
    $ = "Zpw9qKOmhDOzF3GWwJTB"

  condition:
    file_elf_header and any of them
}