rule BazaSignature3
{
  strings:
    $0 = "SNAB-RESURS, OOO" ascii wide
    $1 = "DigiCert EV Code Signing CA (SHA2)" ascii wide
  condition:
    all of them
}