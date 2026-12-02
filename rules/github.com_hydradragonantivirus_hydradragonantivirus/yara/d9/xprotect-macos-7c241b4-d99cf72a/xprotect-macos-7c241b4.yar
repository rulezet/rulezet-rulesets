rule XProtect_MACOS_7c241b4 {
  meta:
    description = "MACOS.7c241b4"

  strings:
    $a1 = "_TransformProcessType"
    $a2 = "_inflateInit"
    $b1 = { 90 4? 63 c? 48 8? 0d ?? ?? 00 00 32 14 08 4c 39 fb }
    $b2 = { 49 63 c6 48 8d 0d ?? ?? 00 00 44 32 3c 08 90 48 8b 85 78 ff ff ff 48 3b 45 80 }
    $b3 = { ff cb [0-2] 48 63 c3 48 8b (15 | 0d) ?? ?? 00 (00 | 00 44) 32 ?? ?? 48 8b ?5 [1-4] 48 3b ?5 }

  condition:
    BINARYALERT_Macho_PRIVATE and any of ($a*) and any of ($b*)
}