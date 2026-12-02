rule EvilGnomeYara {
  meta:
    copyright = "Intezer Labs"
    author    = "Intezer Labs"
    reference = "https://www.intezer.com"

  condition:
    EvilGnomeRC5Key or EvilGnomeDevStrings or EvilGnomeIntezerVaccine
}