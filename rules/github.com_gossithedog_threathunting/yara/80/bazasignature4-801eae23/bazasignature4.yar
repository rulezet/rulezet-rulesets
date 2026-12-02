rule BazaSignature4
{
  strings:
    $0 = "Rumikon LLC" ascii wide
    $1 = "DigiCert EV Code Signing CA (SHA2)" ascii wide
  condition:
    all of them
}