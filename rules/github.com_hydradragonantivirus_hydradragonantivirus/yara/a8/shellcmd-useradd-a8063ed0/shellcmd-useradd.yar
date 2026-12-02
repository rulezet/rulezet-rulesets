rule ShellCmd_UserAdd {
    
  strings:
    $ = /echo[ "]+[\w\d_]+::0:0::\/:\/bin\/[\w"]+[ >]+\/etc\/passwd/

  condition:
    (file_elf_header or shebang_magic) and all of them
}