rule macos_sourpigeon {
  meta:
    description = "MACOS.SOURPIGEON"

  strings:
    $a01 = "SweetIRCApp"
    $a02 = "RoomListViewModel"
    $a03 = "ChatVM"
    $b01 = "_room_id"
    $b02 = "desConfig"
    $b03 = "desContent"
    $b04 = "dirlist"
    $b05 = "isDownloading"
    $b06 = "ser_domain"
    $c01 = "Connection is Failed"
    $c02 = "This request is refused because of your IP address or system version."
    $d01 = "www.safe_meeting.net"
    $e01 = "/Volumes/SafeMeeting/.list.info"
    $e02 = "/Users/Shared/CoreSimulatorXD"
    $e03 = "/Users/Shared/.PodcastsUpdateSSHKey"

  condition:
    BINARYALERT_Macho_PRIVATE and 100KB < filesize and filesize < 6MB and all of ($a*) and (4 of ($b*) or all of ($c*) or any of ($d*) or any of ($e*))
}