rule XProtect_HONKBOX_A {
  meta:
    description = "MACOS.HONKBOX.A"

  strings:
    $ = "e4ppgzueqjiam3qvhzffwraakvcgzrjp5dzl3xzv24w6q5rjr7kq.b32.i2p"
    $ = "ignkbpfquhb66hg74dtkiqietymmhc3xwcfwpspb76b4wdadv2cq.b32.i2p"
    $ = "paknh3ifk3mj2gq5w6gbfzxwa2nd6qleklw37rlzocqipq7q4lca.b32.i2p"
    $ = "hghsfkrat5dd7ikqzk3d3h5jattjxlru6zmxzxd7y3wib6goodmq.b32.i2p"
    $ = "jiasil3a7kcxitu4swlixbnyt6wbbm65kqknqknnvkj2yvj7lliq.b32.i2p"

  condition:
    BINARYALERT_Macho_PRIVATE and any of them and filesize < 200MB
}