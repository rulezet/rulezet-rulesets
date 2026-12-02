rule Dropper_Wget {
      
  strings:
    $ = /wget([ \S])+[; ]+chmod([ \S])+\+x([ \S])+[; ]+.\/(\S)+/

  condition:
    (file_elf_header or shebang_magic) and all of them
}