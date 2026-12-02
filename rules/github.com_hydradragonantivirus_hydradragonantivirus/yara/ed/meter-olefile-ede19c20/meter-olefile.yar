rule Meter_OleFile {
    
  strings:
    $ = "Sub Exploit" fullword ascii
    $ = "python -c" fullword ascii
    $ = "exec(r.read())" fullword ascii

  condition:
    xml_magic and all of them
}