rule PDF_in_LNK
{
meta:
	description = "Identifies Adobe Acrobat artefacts in shortcut (LNK) files."
	author = "@bartblaze"
	date = "2020-01"
	tlp = "White"
strings:
	$ = ".pdf" ascii wide nocase
	$ = "%PDF" ascii wide nocase
condition:
	isLNK and any of them
}