rule Mirai_Gen2 {
      
  strings:
    $ = "cd /tmp || cd /var/run || cd /mnt || cd /root || cd /" fullword ascii
    $ = "makeIPPacket" fullword ascii
    $ = "UDPRAW" fullword ascii
    $ = "sendRAW" fullword ascii
    $ = "HshrQjzbSjHs" fullword ascii

  condition:
    file_elf_header and any of them
}