rule plist_persistence {
  meta:
    description = "Identify common Property List keys in malware."
    author      = "@shellcromancer"
    version     = "1.0"
    date        = "2023.01.12"
    reference   = "https://www.launchd.info"
    DaysofYARA  = "12/100"

  strings:
    $s1 = "RunAtLoad"
    $s2 = "KeepAlive"
    $s3 = "UserName"

  condition:
    file_plist and
    any of them
}