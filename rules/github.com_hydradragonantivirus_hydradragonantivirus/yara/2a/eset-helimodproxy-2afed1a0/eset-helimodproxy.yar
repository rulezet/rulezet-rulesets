rule ESET_Helimodproxy {
  meta:
    description = "HelimodProxy malicious Apache module"
    author      = "ESET, spol. s r.o."
    id          = "8c05bd0b-9645-580c-ac80-58e45b2a8884"
    date        = "2024-04-27"
    modified    = "2024-04-27"
    reference   = "https://github.com/eset/malware-ioc/"
    source_url  = "https://github.com/eset/malware-ioc/blob/21381c70ad030105cf9edb092dfd1cae29753286/windigo/helimod.yar#L32-L54"
    license_url = "https://github.com/eset/malware-ioc/blob/21381c70ad030105cf9edb092dfd1cae29753286/LICENSE"
    hash        = "e39667aa137e315bc26eaef791ccab52938fd809"
    logic_hash  = "9e3d57add1042eff41b42f0c8d46ed37af4092d5af4d4b2088b07992a4649bc2"
    score       = 75
    quality     = 80
    tags        = ""
    license     = "BSD 2-Clause"
    version     = 1

  strings:
    $1 = "secret\x00%s:%u"
    $2 = "/%s/%s/%s%s"
    $3 = "ad\x00pmt"
    $4 = "mod_dir.c"
    $5 = "pmtad"

  condition:
    ESET_Apachemodule_PRIVATE and ($1 or ($2 and $3) or ($4 and $5))
}