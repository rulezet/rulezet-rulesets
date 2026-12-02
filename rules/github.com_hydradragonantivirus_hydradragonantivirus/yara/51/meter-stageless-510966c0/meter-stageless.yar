rule Meter_Stageless {
    
  strings:
    $ = "MSF_LICENSE" fullword ascii
    $ = "mettle_get_procmgr" fullword ascii

  condition:
    file_elf_header and any of them
}