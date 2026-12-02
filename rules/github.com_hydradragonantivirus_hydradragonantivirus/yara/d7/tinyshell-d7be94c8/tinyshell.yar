rule TinyShell {
        
  strings:
    $ = "s:p:c::"      $ = "Usage: %s [ -c [ connect_back_host ] ] [ -s secret ] [ -p port ]"  
  condition:
    file_elf_header and all of them
}