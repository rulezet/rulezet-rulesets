rule XMRStak_Generic {
    
  strings:
    $ = "XMRSTAK_VERSION" fullword ascii
    $ = "pool.usxmrpool.com" fullword ascii nocase
    $ = "donate.xmr-stak.net" fullword ascii nocase
    $ = "xmr-stak-rx" fullword ascii

  condition:
    file_elf_header and 2 of them
}