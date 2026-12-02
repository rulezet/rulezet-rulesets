rule Backdoor_Generic {
  strings:
    $ = "connecting to backdoor" fullword ascii nocase
    $ = "backdoor installed" fullword ascii

  condition:
    file_elf_header and any of them
}