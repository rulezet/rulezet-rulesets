rule Xmrig_Generic {
    
  strings:
    $ = "xmrig.com" fullword ascii nocase
    $ = "cryptonight" fullword ascii
    $ = "_ZN5xmrig" ascii
    $ = "Usage: xmrig [OPTIONS]" ascii
    $ = "xmrig.json" fullword ascii
    $ = "xmrigMiner" fullword ascii
    $ = "jcxmrig" ascii
    $ = "xmrigvertar" ascii

  condition:
    file_elf_header and 3 of them
}