rule XProtect_OSX_Particle_Smasher_A {
  meta:
    description = "OSX.ParticleSmasher.A"

  strings:
    $a1 = { 63 6F 75 6C 64 6E 27 74 20 6F 70 65 6E 20 74 68 65 20 64 62 00 }
    $a2 = { 25 40 2F 4F 50 45 52 41 2E 7A 69 70 00 }
    $a3 = { 25 40 2F 43 48 52 4F 4D 45 5F 25 40 2E 7A 69 70 00 }
    $a4 = { 25 40 2F 53 41 46 41 52 49 2E 7A 69 70 00 }
    $a5 = { 25 40 2F 46 49 52 45 46 4F 58 5F 25 40 2E 7A 69 70 00 }
    $a6 = { 63 70 20 25 40 2F 70 6C 61 63 65 73 2E 73 71 6C 69 74 65 20 25 40 2F 70 6C 61 63 65 73 2E 73 71 6C 69 74 65 2E 64 75 6D 70 00 }
    $a7 = { 63 70 20 25 40 2F 48 69 73 74 6F 72 79 20 25 40 2F 48 69 73 74 6F 72 79 2E 64 75 6D 70 00 }

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 450000 and all of ($a*)
}