rule Fhsec_Generic {
  
  strings:
    $ = "__crontab_default.txt" ascii
    $ = "__user.txt" ascii
    $ = "__all.txt" ascii

  condition:
    pyc_magic and all of them
}