package auth

// What an installation can do, as things a tenant may be granted.
//
// These are not permissions: a permission says whether a PERSON may
// change something, a capability says whether their TENANT is allowed
// to have it at all. An owner with every permission still cannot switch
// on a shaper their tenant was never sold.
//
// Keyed on short names that go in the database and stay there. The
// label and the sentence are what an operator reads when deciding
// whether a customer gets it, so they describe the effect rather than
// the mechanism.
type Capability struct {
	Key   string `json:"key"`
	Name  string `json:"name"`
	What  string `json:"what"`
	Needs string `json:"needs,omitempty"`
}

var Capabilities = []Capability{
	{
		Key:  "waf",
		Name: "Web application firewall",
		What: "Inspect requests and block attacks: SQL injection, cross-site " +
			"scripting, traversal and the rest. Includes anti-bot and schema " +
			"validation where a profile asks for them.",
		Needs: "An open-appsec agent on the engines serving the tenant's sites.",
	},
	{
		Key:  "shaper",
		Name: "Traffic shaping",
		What: "Cap how many requests a second and how many connections one " +
			"visitor may use, per site.",
	},
	{
		Key:  "reputation",
		Name: "IP reputation",
		What: "Refuse addresses that CrowdSec or a subscribed blocklist says " +
			"are hostile, and let the tenant manage its own bans and exemptions.",
		Needs: "CrowdSec running on the installation.",
	},
	{
		Key:   "geoip",
		Name:  "Country filtering",
		What:  "Allow or block visitors by the country their address is in.",
		Needs: "A GeoIP database, which the platform provides.",
	},
	{
		Key:  "cache",
		Name: "Caching",
		What: "Serve repeated responses from the proxy instead of the backend.",
	},
	{
		Key:  "access",
		Name: "Access lists",
		What: "Restrict a site to named addresses, or put a password in front of it.",
	},
	{
		Key:  "mtls",
		Name: "Client certificates",
		What: "Demand a certificate from the visitor, issued by a named authority.",
	},
}

// CapabilityKeys lists them in the order above, which is roughly the
// order an operator thinks about them.
func CapabilityKeys() []string {
	out := make([]string, 0, len(Capabilities))
	for _, c := range Capabilities {
		out = append(out, c.Key)
	}
	return out
}

// KnownCapability keeps a typo out of the grants table. A grant of
// "shapper" would be stored happily and never match anything, so the
// tenant would be told they have it and find that they do not.
func KnownCapability(k string) bool {
	for _, c := range Capabilities {
		if c.Key == k {
			return true
		}
	}
	return false
}
