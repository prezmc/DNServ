package filter

// BundleList is one blocklist inside a category bundle.
type BundleList struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	// By is who maintains the list, Home its project page and Covers
	// what it blocks, shown by the category's info button.
	By     string `json:"by"`
	Home   string `json:"home"`
	Covers string `json:"covers"`
}

// Bundle is a category of blocking (ads, adult sites, gambling, ...) that
// adds a few curated lists in one click. Bundles stack on top of the
// protection level; they only add rows to the normal blocklist settings,
// so the lists can still be renamed, switched off or removed one by one.
type Bundle struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	About string `json:"about"`
	// Warning says what may stop working, if anything usually does.
	Warning string       `json:"warning,omitempty"`
	Lists   []BundleList `json:"lists"`
}

const (
	hagezi     = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/"
	hageziBy   = "HaGeZi"
	hageziHome = "https://github.com/hagezi/dns-blocklists"
)

// hz is a HaGeZi list from the adblock folder.
func hz(name, file, covers string) BundleList {
	return BundleList{name, hagezi + file, hageziBy, hageziHome, covers}
}

// Bundles is the catalog, kept to well-maintained lists in a format DNServ
// reads fully (AdBlock-style domain rules or hosts files).
var Bundles = []Bundle{
	{ID: "ads", Name: "Ads and pop-ups", About: "Ad networks and pop-up or pop-under ad domains.",
		Lists: []BundleList{
			{"AdGuard DNS filter", "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt", "AdGuard", "https://github.com/AdguardTeam/AdGuardSDNSFilter", "Ad and tracker domains, made from AdGuard's browser filters for DNS use."},
			hz("HaGeZi Pop-Up Ads", "popupads.txt", "Pop-up, pop-under and redirect ad domains."),
		}},
	{ID: "malware", Name: "Malware and phishing", About: "Known malware, phishing, scam and crypto-mining domains, updated daily.",
		Lists: []BundleList{
			hz("HaGeZi Threat Intelligence", "tif.txt", "Malware, phishing, scam and command-and-control domains gathered from many threat feeds."),
			{"Phishing Army", "https://phishing.army/download/phishing_army_blocklist.txt", "Phishing Army", "https://phishing.army/", "Phishing sites, gathered from several public phishing feeds."},
			{"URLhaus malicious domains", "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-agh.txt", "malware-filter, from abuse.ch URLhaus data", "https://gitlab.com/malware-filter/urlhaus-filter", "Sites currently spreading malware."},
			{"NoCoin crypto mining", "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/nocoin.txt", "hoshsadiq", "https://github.com/hoshsadiq/adblock-nocoin-list", "Browser crypto-mining scripts."},
		}},
	{ID: "scams", Name: "Scams and fake shops", About: "Fake shops, fake streaming sites and other scam sites.",
		Lists: []BundleList{
			hz("HaGeZi Fake", "fake.txt", "Fake shops, fake streaming and support sites, and other scams."),
		}},
	{ID: "smarttv", Name: "Smart TV tracking", About: "What Samsung, LG, Roku and Fire TV sets report about what you watch.",
		Warning: "Some TV app stores or firmware updates may stop working.",
		Lists: []BundleList{
			hz("HaGeZi Samsung tracking", "native.samsung.txt", "Tracking and logging from Samsung TVs, phones and other devices."),
			hz("HaGeZi LG webOS tracking", "native.lgwebos.txt", "Tracking and logging from LG webOS TVs."),
			hz("HaGeZi Roku tracking", "native.roku.txt", "Tracking and logging from Roku players and TVs."),
			hz("HaGeZi Amazon tracking", "native.amazon.txt", "Tracking and logging from Amazon devices, such as Fire TV."),
			// The hosts version: Perflyst keeps it current (the AdGuard
			// version, SmartTV-AGH.txt, stopped getting new domains).
			{"Perflyst Smart TV", "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SmartTV.txt", "Perflyst", "https://github.com/Perflyst/PiHoleBlocklist", "Smart TV tracking and ads across many brands (LG, Samsung, Sony, Hisense, Panasonic and more)."},
		}},
	{ID: "telemetry", Name: "Phone and computer tracking", About: "Telemetry from Windows and Office, Apple, Xiaomi and TikTok.",
		Warning: "Can slow some Windows or Apple features, such as error reports.",
		Lists: []BundleList{
			hz("HaGeZi Windows and Office tracking", "native.winoffice.txt", "Windows and Office telemetry."),
			hz("HaGeZi Apple tracking", "native.apple.txt", "Apple device telemetry and analytics."),
			hz("HaGeZi Xiaomi tracking", "native.xiaomi.txt", "Xiaomi phone and device telemetry."),
			hz("HaGeZi TikTok tracking", "native.tiktok.txt", "TikTok tracking and analytics domains."),
		}},
	{ID: "adult", Name: "Adult sites", About: "Pornography and other adult content.",
		Lists: []BundleList{
			hz("HaGeZi NSFW", "nsfw.txt", "Pornography and other adult sites."),
		}},
	{ID: "gambling", Name: "Gambling", About: "Betting, casino and lottery sites.",
		Lists: []BundleList{
			hz("HaGeZi Gambling", "gambling.txt", "Betting, casino and lottery sites."),
		}},
	{ID: "piracy", Name: "Piracy", About: "Illegal streaming, torrent and download sites.",
		Lists: []BundleList{
			hz("HaGeZi Anti-Piracy", "anti.piracy.txt", "Illegal streaming, torrent and download sites."),
		}},
	{ID: "bypass", Name: "VPNs, proxies and DNS bypass", About: "Services that let devices get around filtering.",
		Warning: "Blocks VPN apps, including work VPNs.",
		Lists: []BundleList{
			hz("HaGeZi DoH, VPN and proxy bypass", "doh-vpn-proxy-bypass.txt", "Encrypted DNS, VPN, proxy and Tor services that get around filtering."),
		}},
}
