rule Ddgs_d618 {
      
  strings:
    $ = "miner.go" fullword ascii
    $ = "backdoor.go" fullword ascii
    $ = "(*backdoor)" fullword ascii
    $ = "(*miner" ascii

  condition:
    file_elf_header and 2 of them
}