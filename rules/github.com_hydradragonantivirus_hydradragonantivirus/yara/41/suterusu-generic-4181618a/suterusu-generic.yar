rule Suterusu_Generic {
            
  strings:
    $ = "suterusu"
    $ = "srcversion="
    $ = "Hiding PID"
    $ = "/proc/net/tcp"

  condition:
    file_elf_header and all of them
}