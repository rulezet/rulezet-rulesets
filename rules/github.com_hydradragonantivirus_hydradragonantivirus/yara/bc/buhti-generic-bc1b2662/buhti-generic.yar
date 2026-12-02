rule Buhti_Generic {
  
  strings:
    $ = "Welcome to buhtiRansom" fullword ascii
    $ = "https://satoshidisk.com/pay/CHfZ5r" fullword ascii

  condition:
    file_elf_header and all of them
}