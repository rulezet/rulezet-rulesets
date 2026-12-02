rule Pupy_Generic {
  strings:
    $ = "PUPY_CONFIG_COMES_HERE" fullword ascii

  condition:
    file_elf_header and all of them
}