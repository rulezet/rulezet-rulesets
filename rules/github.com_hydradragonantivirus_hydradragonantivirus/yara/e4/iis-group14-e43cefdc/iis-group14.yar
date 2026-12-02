rule IIS_Group14 {
  meta:
    description = "Detects Group 14 native IIS malware family"
    author      = "ESET Research"
    date        = "2021-08-04"
    reference   = "https://www.welivesecurity.com/"
    source      = "https://github.com/eset/malware-ioc/"
    license     = "BSD 2-Clause"
    version     = "1"

  strings:
    $i1 = "agent-self: %s"
    $i2 = "/utf.php?key="
    $i3 = "/self.php?v="
    $i4 = "<script type=\"text/javascript\" src=\"//speed.wlaspsd.co"
    $i5 = "now.asmkpo.co"

    $s1 = "Baiduspider"
    $s2 = "360Spider"
    $s3 = "Sogou"
    $s4 = "YisouSpider"
    $s6 = "HTTP_X_FORWARDED_FOR"

  condition:
    ESET_IIS_Native_Module_PRIVATE and 2 of ($i*) or 5 of them
}