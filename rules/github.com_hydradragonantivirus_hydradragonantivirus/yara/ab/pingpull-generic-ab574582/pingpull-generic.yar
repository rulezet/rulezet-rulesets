rule PingPull_Generic {
    
  strings:
    $ = "sbd:2345:respawn:%s -f\" >> /etc/inittab" fullword ascii

  condition:
    file_elf_header and all of them
}