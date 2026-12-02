rule Flooder_Generic {
  strings:
    $ = "Flooding %s" fullword ascii
    $ = "LOLNOGTFO" fullword ascii
    $ = "KILLATTK" fullword ascii
    $ = "[UDP] Failed to ddos" fullword ascii
    $ = "[HTTP] Flooding" fullword ascii
    $ = "[UDP] Flooding Rooted Spoof" fullword ascii
    $ = "[http flood]" fullword ascii
    $ = "Opening sockets" fullword ascii
    $ = "Sending attack" fullword ascii
    $ = "Flooding with" fullword ascii
    $ = "HACKPGK" fullword ascii
    $ = "RANDOMFLOOD" fullword ascii
    $ = "ACKFLOOD" fullword ascii
        $ = "udp flooder" ascii
    $ = "SYNFLOOD" ascii
    $ = "SYN_Flood" ascii
    $ = "udp_flood" ascii
    $ = "udpflood" ascii
    $ = "HTTPFLOOD" ascii
    $ = "RANDOMFLOOD" ascii

  condition:
    file_elf_header and 2 of them
}