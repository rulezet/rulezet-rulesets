rule ESET_Helimodsteal {
  meta:
    description = "HelimodSteal malicious Apache module"
    author      = "ESET, spol. s r.o."
    id          = "0c174106-324b-50db-bfce-46cf00df337e"
    date        = "2024-04-27"
    modified    = "2024-04-27"
    reference   = "https://github.com/eset/malware-ioc/"
    source_url  = "https://github.com/eset/malware-ioc/blob/21381c70ad030105cf9edb092dfd1cae29753286/windigo/helimod.yar#L81-L105"
    license_url = "https://github.com/eset/malware-ioc/blob/21381c70ad030105cf9edb092dfd1cae29753286/LICENSE"
    hash        = "e39667aa137e315bc26eaef791ccab52938fd809"
    logic_hash  = "b94999350300f433f69b77042c641906500b155050f4fdc4bb47bde81dd2bb35"
    score       = 75
    quality     = 80
    tags        = ""
    license     = "BSD 2-Clause"
    version     = 1

  strings:
    $h1 = "secret\x00%s:%"
    $h2 = "$!%#!$"
    $h3 = "mod_security2.c"
    $s1 = "p0sT5n1F3r"
    $s2 = "ENGINE_ON"
    $s3 = "POST "

  condition:
    ESET_Apachemodule_PRIVATE and any of ($h*) and any of ($s*)
}