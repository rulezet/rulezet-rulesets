rule BazaSignature6
{
  strings:
    $0 = "Bespoke Software Solutions Limited" ascii wide
    $1 = "DigiCert EV Code Signing CA (SHA2)" ascii wide
  condition:
    all of them
}