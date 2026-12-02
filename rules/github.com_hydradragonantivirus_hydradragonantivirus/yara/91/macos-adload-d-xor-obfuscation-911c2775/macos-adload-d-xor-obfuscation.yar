rule macos_adload_d_xor_obfuscation {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $symbol1 = "_TransformProcessType"
    $symbol2 = "_inflateInit"

    $code1 = { 90 4? 63 c? 48 8? 0d ?? ?? 00 00 32 14 08 4c 39 fb }
    $code2 = { 49 63 c6 48 8d 0d ?? ?? 00 00 44 32 3c 08 90 48 8b 85 78 ff ff ff 48 3b 45 80 }
    $code3 = { ff cb [0-2] 48 63 c3 48 8b (15 | 0d) ?? ?? 00 (00 | 00 44) 32 ?? ?? 48 8b ?5 [1-4] 48 3b ?5 }

  condition:
    BINARYALERT_Macho_PRIVATE and all of ($symbol*) and any of ($code*)
}