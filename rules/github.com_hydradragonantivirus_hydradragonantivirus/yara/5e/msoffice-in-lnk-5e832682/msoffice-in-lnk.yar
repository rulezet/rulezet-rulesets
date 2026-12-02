rule MSOffice_in_LNK
{
meta:
	description = "Identifies Microsoft Office artefacts in shortcut (LNK) files."
	author = "@bartblaze"
	date = "2020-01"
	tlp = "White"
strings:
	$ = "winword" ascii wide nocase
	$ = "excel" ascii wide nocase
	$ = "powerpnt" ascii wide nocase
	$ = ".rtf" ascii wide nocase
	$ = ".doc" ascii wide nocase 	$ = ".dot" ascii wide nocase 	$ = ".xls" ascii wide nocase 	$ = ".xla" ascii wide nocase
	$ = ".csv" ascii wide nocase
	$ = ".ppt" ascii wide nocase 	$ = ".pps" ascii wide nocase 	$ = ".xml" ascii wide nocase
condition:
	isLNK and any of them
}