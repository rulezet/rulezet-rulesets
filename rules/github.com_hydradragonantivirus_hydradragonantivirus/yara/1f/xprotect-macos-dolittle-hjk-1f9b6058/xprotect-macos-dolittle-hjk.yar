rule XProtect_MACOS_DOLITTLE_HJK {
  meta:
    description = "MACOS.DOLITTLE.HJK"

  strings:
    $a01 = "NSAppleScript"
    $a02 = "initWithSource"
    $b01 = "NSRegularExpression"
    $b02 = "rangeOfFirstMatchInString"
    $c01 = "URLWithString"
    $c02 = "initWithURL"
    $c03 = "setHTTPMethod"
    $d01 = "UTF8String"
    $d02 = "stringWithFormat"
    $d03 = "componentsSeparatedByString"
    $d04 = "objectAtIndexedSubscript"
    $d05 = "intValue"
    $d06 = "appendFormat"
    $e01 = "URLForApplicationWithBundleIdentifier"
    $e02 = "URLForApplicationToOpenURL"
    $e03 = "bundleWithURL"
    $f01 = "setLaunchPath"
    $f02 = "setArguments"
    $f03 = "pipe"
    $f04 = "setStandardOutput"
    $f05 = "launch"
    $f06 = "fileHandleForReading"
    $f07 = "readDataToEndOfFile"
    $f08 = "waitUntilExit"
    $h01 = "setTitleVisibility"
    $h02 = "setTitlebarAppearsTransparent"
    $h03 = "contentRectForFrameRect"
    $h04 = "effectiveAppearance"
    $h05 = "setBackgroundColor"
    $h06 = "initWithFrame"
    $h07 = "setButtonType"
    $h08 = "setBezelStyle"
    $g   = "setIgnoresMouseEvents"
    $i   = "/usr/lib/libobjc.A.dylib"
    $j   = "/System/Library/Frameworks/"

  condition:
    BINARYALERT_Macho_PRIVATE and 100KB < filesize and filesize < 1MB
    and all of ($a*)
    and all of ($b*)
    and 2 of ($c*)
    and 5 of ($d*)
    and 2 of ($e*)
    and 6 of ($f*)
    and $g
    and 6 of ($h*)
    and $i
    and (
      (not (uint32be(0) == 0xcafebabe and uint32(4) < 0x14000000) and #j <= 8)
      or ((uint32be(0) == 0xcafebabe and uint32(4) < 0x14000000) and #j <= 16)
    )
}