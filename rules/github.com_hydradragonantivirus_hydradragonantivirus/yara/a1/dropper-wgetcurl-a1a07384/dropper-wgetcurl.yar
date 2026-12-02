rule Dropper_WgetCurl {
        
  strings:
    $ = /wget([ \S])+[; |]+curl([ \S]+)\-O([ \S])+[ |]+[&|; ]+chmod[&|; \d\w\.]+\//

  condition:
    (file_elf_header or shebang_magic) and all of them
}