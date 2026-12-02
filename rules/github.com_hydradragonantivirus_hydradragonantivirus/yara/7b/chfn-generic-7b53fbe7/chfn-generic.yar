rule Chfn_Generic {
  strings:
    $ = "setpwnam" fullword ascii

  condition:
    file_elf_header and all of them
}