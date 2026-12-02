rule XProtect_MACOS_cb4abc2 {
  meta:
    description = "MACOS.cb4abc2"

  strings:
    $s1 = "/Library/LaunchAgents/com.aex-loop.agent.plist"
    $s2 = "/Library/LaunchDaemons/com.aex-loop.agent.plist"
    $s3 = "/proc/%d/task"
    $s4 = "/proc/%d/cmdline"
    $s5 = "/proc/%d/status"
    $s6 = "c_2910.cls"
    $s7 = "k_3872.cls"
    $s8 = "/Library/Caches/com.apple.appstore.db"
    $s9 = "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/65.0.3325.181 Safari/537.36"

  condition:
    BINARYALERT_Macho_PRIVATE and filesize < 1MB and all of them
}