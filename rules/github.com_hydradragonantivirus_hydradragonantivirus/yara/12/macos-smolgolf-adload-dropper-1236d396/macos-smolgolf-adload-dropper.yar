rule macos_smolgolf_adload_dropper {
  meta:
    description = "MACOS.ADLOAD"

  strings:
    $varName     = "main.DownloadURL"
    $libraryName = "github.com/denisbrodbeck/machineid.ID"
    $execCommand = "os/exec.Command"

  condition:
    BINARYALERT_Macho_PRIVATE and all of them
}