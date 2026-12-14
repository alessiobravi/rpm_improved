// Package presets holds named bundles of WAF exceptions for software that is
// known to trip particular rules.
//
// They live in code, not in the database, for two reasons. An upgrade should
// improve everyone's presets without a migration, and a preset is a security
// decision that belongs under review in version control rather than edited
// live in a form.
//
// Every entry below is deliberately narrow. A preset that exempts a whole
// application is not a preset, it is switching protection off with a
// friendlier name -- so each one is scoped to the specific paths or
// parameters that genuinely misfire, and says what it gives up.
package presets

// Exception is one rule within a preset. Fields match the WAF exception
// model; empty fields are not part of the match.
type Exception struct {
	URL        string
	ParamName  string
	Protection string
	// Why this specific exemption is needed and what it costs.
	Why string
}

type Preset struct {
	Key  string
	Name string
	// What the software is, and why it trips rules.
	Description string
	// Said plainly, because every exception is a hole and the person
	// switching it on should know its shape.
	Tradeoff   string
	Exceptions []Exception
}

// All is the catalogue, in the order it should be offered.
var All = []Preset{
	{
		Key:  "rpm-improved",
		Name: "RPM Improved",
		Description: "This panel, published through the proxy it configures. Its own API " +
			"carries long opaque tokens, JSON bodies and paths full of slashes and dots.",
		Tradeoff: "Exempts this product's own routes on the host you apply it to, and " +
			"nothing else. " +
			"Without it a sensitive profile refuses the control plane, which is how an " +
			"administrator locks themselves out of the thing they would use to fix it. " +
			"Apply it only to the host that actually serves this panel.",
		Exceptions: []Exception{
			{URL: "/api/v1/", Why: "session tokens and JSON bodies read as injection"},
			{URL: "/api/page/", Why: "the refusal page and its assets are served from here"},
			{URL: "/unblock", Why: "the way out for someone blocked by mistake. Whoever " +
				"reaches it has already been refused once, so inspecting it is how a " +
				"false positive becomes permanent"},
			{URL: "/status", Why: "the public status page, which people look at " +
				"precisely when something is wrong"},
			{URL: "/status.json", Why: "the same page for anything that polls it"},
		},
	},
	{
		Key:         "wordpress",
		Name:        "WordPress",
		Description: "Post and page editing sends HTML and SQL-like text through the admin, and admin-ajax carries arbitrary plugin payloads.",
		Tradeoff:    "Exempts the admin editor and admin-ajax only. Anything a visitor can reach stays fully inspected; an attacker who already has an admin session is not stopped by these paths.",
		Exceptions: []Exception{
			{URL: "/wp-admin/post.php", Why: "post bodies legitimately contain SQL-like and HTML content"},
			{URL: "/wp-admin/admin-ajax.php", Why: "plugins post arbitrary structured payloads here"},
			{URL: "/wp-admin/theme-editor.php", Why: "the editor posts PHP source, which reads as code injection"},
			{URL: "/wp-json/", Why: "the REST API carries JSON bodies that trip body inspection"},
		},
	},
	{
		Key:         "wordpress-xmlrpc",
		Name:        "WordPress XML-RPC",
		Description: "xmlrpc.php accepts XML payloads that look like injection attempts.",
		Tradeoff:    "Only switch this on if something actually uses XML-RPC. It is a common brute-force and amplification target, and disabling it outright is usually better than exempting it.",
		Exceptions: []Exception{
			{URL: "/xmlrpc.php", Why: "XML bodies read as injection"},
		},
	},
	{
		Key:         "phpmyadmin",
		Name:        "phpMyAdmin",
		Description: "The whole point of it is to send SQL, so SQL-injection rules fire on normal use.",
		Tradeoff:    "Broad by necessity: SQL inspection is effectively off for these paths. Put phpMyAdmin behind an access list as well -- this preset assumes only trusted people reach it.",
		Exceptions: []Exception{
			{URL: "/phpmyadmin/", Protection: "sql_injection", Why: "SQL is the payload"},
		},
	},
	{
		Key:         "nextcloud",
		Name:        "Nextcloud / ownCloud",
		Description: "WebDAV paths and chunked uploads carry binary and XML bodies.",
		Tradeoff:    "Exempts WebDAV endpoints. File contents are not inspected there, which is the trade for uploads working at all.",
		Exceptions: []Exception{
			{URL: "/remote.php/dav/", Why: "WebDAV bodies are XML and binary"},
			{URL: "/remote.php/webdav/", Why: "as above, legacy path"},
			{URL: "/apps/files/ajax/", Why: "file operations post structured payloads"},
		},
	},
	{
		Key:         "search",
		Name:        "Site search",
		Description: "Search boxes legitimately receive quotes, apostrophes and words like SELECT or UNION.",
		Tradeoff:    "Exempts the usual search parameters everywhere on the host. A search box that puts its input into SQL unescaped is still vulnerable -- this hides the symptom, so fix the query too.",
		Exceptions: []Exception{
			{ParamName: "q", Why: "the conventional search parameter"},
			{ParamName: "s", Why: "WordPress search"},
			{ParamName: "search", Why: "common alternative"},
			{ParamName: "query", Why: "common alternative"},
		},
	},
	{
		Key:         "graphql",
		Name:        "GraphQL",
		Description: "A GraphQL query is structured text that reads like injection.",
		Tradeoff:    "Exempts the query parameter and the usual endpoint. GraphQL depth and complexity limits are a separate concern this does not address.",
		Exceptions: []Exception{
			{URL: "/graphql", Why: "the endpoint carries query documents"},
			{ParamName: "query", Why: "the query document itself"},
		},
	},
	{
		Key:         "webhooks",
		Name:        "Incoming webhooks",
		Description: "Third-party webhook bodies carry escaped JSON, URLs and signatures that trip body rules.",
		Tradeoff:    "Exempts common webhook paths. Verify the sender's signature in your application -- this preset does nothing to confirm who sent the request.",
		Exceptions: []Exception{
			{URL: "/webhook", Why: "conventional path"},
			{URL: "/webhooks/", Why: "conventional prefix"},
			{URL: "/api/webhook", Why: "conventional path"},
		},
	},
	{
		Key:         "git-http",
		Name:        "Git over HTTP",
		Description: "Pack transfer sends compressed binary that reads as an encoded payload.",
		Tradeoff:    "Exempts the git transfer endpoints. Repository contents are not inspected, which is unavoidable for the protocol to work.",
		Exceptions: []Exception{
			{URL: "/info/refs", Why: "reference advertisement"},
			{URL: "/git-upload-pack", Why: "pack transfer is binary"},
			{URL: "/git-receive-pack", Why: "as above, on push"},
		},
	},
}

func ByKey(key string) (Preset, bool) {
	for _, p := range All {
		if p.Key == key {
			return p, true
		}
	}
	return Preset{}, false
}

// Validate reports unknown keys rather than ignoring them. A preset silently
// dropped because of a typo leaves someone believing an exemption is in place
// when nothing was applied.
func Validate(keys []string) error {
	for _, k := range keys {
		if _, ok := ByKey(k); !ok {
			return &UnknownPreset{Key: k}
		}
	}
	return nil
}

type UnknownPreset struct{ Key string }

func (e *UnknownPreset) Error() string {
	return "unknown WAF preset " + e.Key + "; it may have been renamed or removed in an upgrade"
}
