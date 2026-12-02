rule Ramen_0aa0 {
  strings:
    $ = { 68 50 86 04 08 e8 6f fe ff ff }
    $ = "65K.ghcxLunpw"
    $ = "/usr/lib/ldliblogin.so"

  condition:
    file_elf_header and any of them
}