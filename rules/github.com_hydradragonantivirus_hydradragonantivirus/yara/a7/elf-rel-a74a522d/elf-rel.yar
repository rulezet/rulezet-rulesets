rule elf_rel {
  condition:
    file_elf_header and uint16(16) == 0x01
}