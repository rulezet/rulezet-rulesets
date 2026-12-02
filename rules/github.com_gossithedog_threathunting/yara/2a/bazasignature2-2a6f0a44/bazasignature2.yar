rule BazaSignature2
{
  strings:
    $0 = "Infinite Programming Limited" ascii wide
    $1 = "DigiCert EV Code Signing CA (SHA2)" ascii wide
  condition:
    all of them
}