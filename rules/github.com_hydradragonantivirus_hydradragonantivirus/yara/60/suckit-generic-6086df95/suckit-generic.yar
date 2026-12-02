rule Suckit_Generic {
  strings:
    $ = "Starting backdoor daemon" fullword ascii
    $ = "Backdoor made by" fullword ascii
    $ = "Can't execve shell" fullword ascii
    $ = "pqrstuvwxyzabcde" fullword ascii
    $ = "FUCK: Can't fork child" fullword ascii
    $ = "Please enter new rootkit password" fullword ascii
    $ = "Failed to hide pid" fullword ascii
    $ = "Failed to unhide pid" fullword ascii

  condition:
    file_elf_header and 3 of them
}