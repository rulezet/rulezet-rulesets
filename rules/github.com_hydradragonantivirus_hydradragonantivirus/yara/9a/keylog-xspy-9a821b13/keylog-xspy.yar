rule Keylog_Xspy {
      
  strings:
    $ = "DISPLAY" fullword ascii
    $ = "for snoopng" fullword ascii

  condition:
    file_elf_header and all of them
}