rule Zyxel_Generic {
  strings:
    $ = "killer_kill_by_port" fullword ascii

  condition:
    file_elf_header and all of them
}