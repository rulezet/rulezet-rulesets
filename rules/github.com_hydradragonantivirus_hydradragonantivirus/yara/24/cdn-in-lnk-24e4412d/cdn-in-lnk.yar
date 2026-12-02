rule CDN_in_LNK
{
meta:
	description = "Identifies CDN (Content Delivery Network) domain in shortcut (LNK) file."
	author = "@bartblaze"
	date = "2020-03"
	tlp = "White"
strings:
	$ = "cdn." ascii wide nocase 	$ = "githubusercontent" ascii wide nocase
	$ = "googleusercontent" ascii wide nocase
	$ = "cloudfront" ascii wide nocase
	$ = "amazonaws" ascii wide nocase
	$ = "akamai" ascii wide nocase
	$ = "cdn77" ascii wide nocase
	$ = "discordapp" ascii wide nocase
condition:
	isLNK and any of them
}