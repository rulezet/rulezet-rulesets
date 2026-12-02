rule XProtect_OSX_28a9883 {
  meta:
    description = "OSX.28a9883"

  strings:
    $a1 = ":label:plistPath:"
    $a2 = ":bin:plist:"
    $a3 = "!@#$~^&*()[]{}:;<>,.1q2w3e4r5t6y7u8i9o0pAZSXDCFVGBHNJMKLQWERTYUI"

  condition:
    BINARYALERT_Macho_PRIVATE and all of ($a*)
}