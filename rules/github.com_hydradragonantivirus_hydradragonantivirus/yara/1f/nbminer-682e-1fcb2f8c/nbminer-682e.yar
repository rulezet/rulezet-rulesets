rule NBMiner_682e {
      
  strings:
    $ = "/mnt/d/code/NBMiner"
    $ = "_ZN5Miner10signalStopEv"

  condition:
    file_elf_header and any of them
}