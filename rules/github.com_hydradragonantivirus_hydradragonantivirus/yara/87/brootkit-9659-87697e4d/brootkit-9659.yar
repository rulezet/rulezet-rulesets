rule Brootkit_9659 {
        
  strings:
    $ = "br_hide_engine" fullword ascii
    $ = "brootkit_func" fullword ascii
    $ = "br_hide_file" fullword ascii
    $ = "br_hide_proc" fullword ascii
    $ = "br_hide_port" fullword ascii

  condition:
    shebang_magic and 3 of them
}