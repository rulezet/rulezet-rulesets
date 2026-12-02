rule Crontab_AddRoot {
  strings:
    $ = "* * * * root" fullword ascii
    $ = "/etc/crontab" fullword ascii

  condition:
    file_elf_header and all of them
}