rule BazaSignature5
{
  strings:
    $0 = "Best Fud, OOO" ascii wide
    $1 = "DigiCert EV Code Signing CA (SHA2)" ascii wide
  condition:
    all of them
}