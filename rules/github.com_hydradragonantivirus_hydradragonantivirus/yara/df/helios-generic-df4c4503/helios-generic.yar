rule Helios_Generic {
  strings:
    $ = "Botnet Made By greek.Helios" fullword ascii nocase

  condition:
    file_elf_header and all of them
}