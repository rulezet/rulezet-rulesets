rule Large_filesize_LNK
{
meta:
	description = "Identifies shortcut (LNK) file larger than 100KB. Most goodware LNK files are smaller than 100KB."
	author = "@bartblaze"
	date = "2020-01"
	tlp = "White"
condition:
	isLNK and filesize > 100KB
}