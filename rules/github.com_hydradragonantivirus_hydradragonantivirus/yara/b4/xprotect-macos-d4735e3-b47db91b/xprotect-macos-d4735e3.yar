rule XProtect_MACOS_d4735e3 {
  meta:
    description = "MACOS.d4735e3"

  strings:
    $a1 = { 8B B2 C4 67 56 5C 63 42 8E F0 CF C5 F4 8D 87 AE 58 0C 5B A4 14 }
    $a2 = { D2 5A C9 65 FE D7 69 C7 A7 3B F9 5E 6A 35 9B 20 20 65 77 E5 14 }

    $b1 = { 41 0f b6 55 ?? 49 8d 3c 1f 31 c0 4c 89 e6 e8 ?? ?? ?? ?? 49 ff c5 48 83 c3 ?? 48 83 fb ?? 75 ?? }
    $b2 = { 49 89 f5 49 89 fe bf ?? ?? ?? ?? }
    $b3 = { 25 30 32 78 00 }

    $c = { 0f b6 33 31 c6 40 88 31 48 ff c3 48 ff c1 ff ca 75 ?? }

    $d = {
      31 ff e8 ?? ?? ?? ?? 89 c7 e8 ?? ?? ?? ?? e8 ??
      ?? ?? ?? 48 63 c8 48 69 c9 ?? ?? ?? ?? 48 89 ca
      48 c1 ea ?? 48 c1 f9 ?? 01 d1 c1 e1 ?? 8d 0c c9
      f7 d9 8d 7c 08 ?? e8 ?? ?? ?? ??
    }

    $e1 = "0H7BS54qBfuG7almqfvU7cn251BlkNCZhUpbkao0xgqWlWwFLDBXh7hhDpIGkk5voBMrD3CR3pBDKuCpH6KnkIs37zMW1GXh9bB2ueWHSqw="
    $e2 = "upAcukC1qhPrEE9MxoBEv7mMm7PYTsaPopoU+sAIhMPtpRJUc5WAmGJ8jlqvjzczoND92wdqW03S0edck3IAPY=="
    $e3 = "M1ayBai9v8rPFAwXtHFY/vAT+pL1dDhb956tjDcNM7A="
    $e4 = "MlkHVdRbOkra9s+G65MAoLga340t3+zj/u8LPfP3hig="
    $e5 = "1Sib4HfPuRQjpxIpECnxxTPiu3FXOFAHMx/+9MEVv9M+h1ngV7T5WUP3b0zsg0Qd"

    $f = "IJKLMNOPghijklmnABCDEFGHQRSTUVWX456789+/opqrstuvYZabcdefwxyz0123"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 200KB and 1 of ($a*) and 1 of ($b*) and $c and $d and 2 of ($e*) and $f
}