rule EXPL_SignDrop_Payload_DLL_Nov26 {
   meta:
      description = "Detects the hid.dll payload of the SignDrop CLFS privilege escalation exploit, which gets loaded as SYSTEM on the UAC secure desktop, switches to the user's default desktop, starts conhost.exe as SYSTEM and terminates consent.exe. Also matches SignDrop executables that embed the payload as a resource."
      author = "Florian Roth"
      date = "2026-11-13"
      reference = "https://github.com/MSNightmare/SignDrop"
      hash = "c799634115525db95295f18e339a143a0fd1c6ba3a249269b5d00db97b35418d"
      score = 80
      id = "83685599-e0f1-5e92-b595-fd586682e4ac"
   strings:
      $x1 = "\\source\\repos\\hid\\x64\\Release\\hid.pdb" ascii

      $s1 = "WinSta0\\Default" wide fullword
      $s2 = "C:\\Windows\\System32\\conhost.exe" wide fullword
      $s3 = "consent.exe" wide fullword

            $op1 = {
         41 B9 00 00 00 10              48 8D 0D ?? ?? ?? ??           45 33 C0                       33 D2                          FF 15                       }
            $op2 = {
         C7 44 24 28 10 02 00 01           89 44 24 20                    }
            $op3 = {
         44 8B 84 24 ?? ?? 00 00           33 D2                             B9 01 00 00 00                    FF 15 ?? ?? ?? ??                 48 8B C8                          33 D2                             48 8B D8                          FF 15                          }
   condition:
      uint16(0) == 0x5a4d
      and filesize < 10MB
      and (
         $x1 and 1 of ($s*)
         or all of ($s*) and 1 of ($op*)
      )
}