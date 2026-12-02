rule XProtect_MACOS_a6d7810 {
  meta:
    description = "MACOS.a6d7810"

  strings:
    $a0 = "@_IOServiceMatching"
    $a1 = "@_IORegistryEntryCreateCFProperty"

    $b0 = {
      00 8b d5 df 3d d3 8f 3e
      30 d6 55 26 39 a7 e6 fe
      16 ea 5f 66 14 c2 72 b3
      0d f6 1c c9 01 a5 6b 68
      96 c2 9f 45 4e 7d 62 2b
      e8 72 dd ea 99 cf 96 66
      7c 54 1f 88 c7 1c e6 d3
      9d 67 d3 11 c7 e0 5d 44
      5e f2 4b b7 f0 07 d7 64
      cf b4 1b 2d 53 22 88 d9
      3c 16 8a 1a
    }
    $b1 = {
      70 72 6f 63 65 73 73 49
      6e 66 6f 00 61 72 67 75
      6d 65 6e 74 73 00 66 69
      72 73 74 4f 62 6a 65 63
      74 00 6c 61 73 74 50 61
      74 68 43 6f 6d 70 6f 6e
      65 6e 74 00 65 6e 76 69
      72 6f 6e 6d 65 6e 74 00
      70 72 6f 63 65 73 73 49
      64 65 6e 74 69 66 69 65
      72 00 6e 75 6d 62 65 72
      57 69 74 68 49 6e 74 3a
      00 68 6f 73 74 4e 61 6d
      65 00 67 6c 6f 62 61 6c
      6c 79 55 6e 69 71 75 65
      53 74 72 69 6e 67 00 73
      74 72 69 6e 67 57 69 74
      68 46 6f 72 6d 61 74 3a
    }

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 2MB and all of ($a*) and 1 of ($b*)
}