rule elf_dyn {
  condition:
    file_elf_header and uint16(16) == 0x03
}