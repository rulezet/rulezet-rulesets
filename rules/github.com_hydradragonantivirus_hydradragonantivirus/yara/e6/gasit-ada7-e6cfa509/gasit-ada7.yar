rule Gasit_ada7 {
        
  strings:
    $ = "halucin0g3n" fullword ascii
    $ = "root@haiduc" fullword ascii
    $ = "USER: %s PASS: %s HOST: %s PORT: %s --> %s" fullword ascii

  condition:
    file_elf_header and any of them
}