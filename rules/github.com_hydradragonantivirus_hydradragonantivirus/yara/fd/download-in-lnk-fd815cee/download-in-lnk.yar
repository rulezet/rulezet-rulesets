rule Download_in_LNK
{
meta:
	description = "Identifies download artefacts in shortcut (LNK) files."
	author = "@bartblaze"
	date = "2020-01"
	tlp = "White"
strings:
	$ = "bitsadmin" ascii wide nocase
	$ = "certutil" ascii wide nocase
	$ = "ServerXMLHTTP" ascii wide nocase
	$ = "http" ascii wide nocase 	$ = "ftp" ascii wide nocase
	$ = ".url" ascii wide nocase
condition:
	isLNK and any of them
}