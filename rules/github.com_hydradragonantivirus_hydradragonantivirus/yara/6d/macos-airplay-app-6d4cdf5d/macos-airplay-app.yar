rule macos_airplay_app {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $pathA = "com.activitymoniter.agent.plist"
    $pathB = "Library/Application Support/.amoniter"
    $cmdA  = "sleep 5; rm -rf \"%@\""
    $cmdB  = "/usr/bin/unzip"
    $cmdC  = "/bin/sh"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 100KB and 1 of ($path*) and 2 of ($cmd*)
}