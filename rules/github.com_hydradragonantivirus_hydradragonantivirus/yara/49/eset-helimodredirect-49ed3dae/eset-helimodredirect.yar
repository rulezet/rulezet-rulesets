rule ESET_Helimodredirect {
  meta:
    description = "HelimodRedirect malicious Apache module"
    author      = "ESET, spol. s r.o."
    id          = "d8fe674d-8895-5501-b2e3-f74c386e10f0"
    date        = "2024-04-27"
    modified    = "2024-04-27"
    reference   = "https://github.com/eset/malware-ioc/"
    source_url  = "https://github.com/eset/malware-ioc/blob/21381c70ad030105cf9edb092dfd1cae29753286/windigo/helimod.yar#L56-L79"
    license_url = "https://github.com/eset/malware-ioc/blob/21381c70ad030105cf9edb092dfd1cae29753286/LICENSE"
    hash        = "e39667aa137e315bc26eaef791ccab52938fd809"
    logic_hash  = "1a85cae7ee354e5d96e88781b4e0a49757016d8b64dfb80c07a13b36bf9091e2"
    score       = 75
    quality     = 80
    tags        = ""
    license     = "BSD 2-Clause"
    version     = 1

  strings:
    $h1 = "secret\x00%s:%"
    $h2 = "$!%#!$"
    $h3 = "mod_security2.c"
    $r1 = "%s?DOM=%s&URI=%s"
    $r2 = "REDIRECT_URL"

  condition:
    ESET_Apachemodule_PRIVATE and any of ($h*) and any of ($r*)
}