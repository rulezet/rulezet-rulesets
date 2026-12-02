rule macos_adload_common_data {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $ = { 34 0c be 0f 00 7b 08 b6 }
    $ = { 0f 00 b5 01 08 ae 0f 00 }
    $ = { 90 02 10 ac 0f 00 bb 02 }
    $ = { 32 e3 0f 00 fc 02 10 aa }
    $ = { 0f 00 a7 03 16 dc 0f 00 }
    $ = { c0 03 10 a8 0f 00 eb 03 }
    $ = { 08 a6 0f 00 f6 03 10 a4 }
    $ = { 0f 00 a1 04 08 90 0f 00 }
    $ = { fd 04 08 de 0f 00 88 05 }
    $ = { 10 8e 0f 00 b3 05 08 8c }
    $ = { 0f 00 fb 05 08 de 0f 00 }
    $ = { 86 06 10 ea 0e 00 b1 06 }
    $ = { 16 da 0f 00 ca 06 10 e5 }
    $ = { 0e 00 f5 06 37 c6 0f 00 }
    $ = { af 07 10 e3 0e 00 da 07 }
    $ = { 08 e1 0e 00 b6 08 08 de }
    $ = { 0f 00 c1 08 10 8a 0f 00 }
    $ = { ec 08 61 f9 0f 00 dc 09 }
    $ = { 10 88 0f 00 87 0a 08 86 }
    $ = { 0f 00 9e 0a 10 de 0f 00 }
    $ = { b1 0b 49 e5 0f 00 9d 0c }
    $ = { 0f ec 0e 00 aa 0e 05 c6 }

  condition:
    BINARYALERT_Macho_PRIVATE and 3 of them
}