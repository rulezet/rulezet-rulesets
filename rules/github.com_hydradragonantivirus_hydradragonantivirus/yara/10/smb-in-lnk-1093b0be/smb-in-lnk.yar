rule SMB_in_LNK
{
meta:
	description = "Identifies SMB (share) artefacts in shortcut (LNK) files."
	author = "@bartblaze"
	date = "2020-01"
	tlp = "White"
strings:
	$ = "\\c$\\" ascii wide nocase
condition:
	isLNK and any of them
}