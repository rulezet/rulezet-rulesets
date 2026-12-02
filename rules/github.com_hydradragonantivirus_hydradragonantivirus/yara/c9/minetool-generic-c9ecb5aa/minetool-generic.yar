rule MineTool_Generic {
    
  strings:
    $ = "Memory: %u KiB, Iterations: %u, Parallelism: %u lanes, Tag length: %u bytes" fullword ascii
    $ = "Block %.4u [%3u]: %016lx" fullword ascii
    $ = "Started Mining" fullword ascii
    $ = "Miner will restart" fullword ascii
    $ = "Miner not responding" fullword ascii
    $ = "stratum+ssl://" ascii
    $ = "stratum+tcp://" ascii
    $ = "daemon+https://" ascii
    $ = "daemon+http://" ascii

  condition:
    file_elf_header and any of them
}