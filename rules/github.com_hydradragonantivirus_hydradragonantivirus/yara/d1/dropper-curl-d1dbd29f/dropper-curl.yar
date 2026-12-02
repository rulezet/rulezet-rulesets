rule Dropper_Curl {
      
  strings:
    $ = /curl([ \S])+\-O([ \S])+[; ]+cat([ >\.\S])+[; ]+chmod([ \S])+\+x([ \S\*])+[; ]+.\/([\S ])+/

  condition:
    (file_elf_header or shebang_magic) and all of them
}