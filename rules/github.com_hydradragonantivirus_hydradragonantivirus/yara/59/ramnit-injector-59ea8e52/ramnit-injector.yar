rule ramnit_injector {

  meta:
    author = "nazywam"
    module = "ramnit"
    reference = "https://www.cert.pl/en/news/single/ramnit-in-depth-analysis/"

  strings:
    $unpack_dlls = { B8 [4] 50 E8 [4] A3 [4] 68 [4] 68 [4] FF [5] E8 [4] B8 [4] 50 E8 [4] A3 [4] 68 [4] 68 [4] FF [5] E8 }

  condition:
    $unpack_dlls and ramnit_general
}