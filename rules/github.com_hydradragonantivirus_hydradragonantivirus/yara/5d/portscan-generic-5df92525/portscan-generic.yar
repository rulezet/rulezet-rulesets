rule PortScan_Generic {
    
  strings:
    $ = "[i] Scanning:" fullword ascii
    $ = "Usage: %s <b-block> <port> [c-block]" fullword ascii
    $ = "Portscan completed in" fullword ascii
    $ = "FOUND: %s with port %s open" fullword ascii
    $ = "%s:%s %s port: %s --> %s" fullword ascii

  condition:
    file_elf_header and 2 of them
}