rule Intezer_Iranian_Wipers {
  meta:
    copyright   = "Intezer Labs"
    description = "Shamoon, ZeroCleare and Dustman"
    author      = "Intezer Labs"
    reference   = "https://analyze.intezer.com"
    date        = "2020-01-09"

  condition:
    Intezer_Iranian_Wipers1 or
    Intezer_Iranian_Wipers2 or
    Intezer_Iranian_Wipers3
}