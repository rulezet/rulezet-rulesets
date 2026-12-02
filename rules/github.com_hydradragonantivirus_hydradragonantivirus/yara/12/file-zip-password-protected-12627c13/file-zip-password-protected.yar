rule file_zip_password_protected {
  meta:
    description   = "Finds files that look like password-protected ZIP archives"
    last_modified = "2024-02-13"
    author        = "@petermstewart"
    DaysofYara    = "44/100"
    ref           = "https://en.wikipedia.org/wiki/ZIP_(file_format)"
    ref           = "https://twitter.com/tylabs/status/1366728540683599878"

  condition:
    file_zip and
    uint16(6) & 0x1 == 0x1  }