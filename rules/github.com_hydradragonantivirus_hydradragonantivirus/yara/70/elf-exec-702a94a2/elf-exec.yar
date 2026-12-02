rule elf_exec {
  condition:
    file_elf_header and uint16(16) == 0x02
}