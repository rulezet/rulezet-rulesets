rule Long_RelativePath_LNK
{
meta:
	description = "Identifies shortcut (LNK) file with a long relative path. Might be used in an attempt to hide the path."
	author = "@bartblaze"
	date = "2020-01"
	tlp = "White"
strings:
	$ = "..\\..\\..\\..\\" ascii wide nocase
condition:
	isLNK and any of them
}