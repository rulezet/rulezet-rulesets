rule SSHD_95d7 {
      
  strings:
    $ = "Rhosts Authentication disabled, originating port %d not trusted." ascii
    $ = "kHgn4vlwonyP" fullword ascii

  condition:
    file_elf_header and all of them
}