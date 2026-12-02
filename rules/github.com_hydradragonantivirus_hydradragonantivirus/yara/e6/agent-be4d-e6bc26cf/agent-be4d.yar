rule Agent_be4d {
    
  strings:
    $ = "/tmp/.server.sig" fullword ascii
    $ = "touch /tmp/elevate" fullword ascii
    $ = "/c.php?authkey=" fullword ascii

  condition:
    file_elf_header and any of them
}