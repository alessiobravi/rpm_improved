package npmimport

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Result is what a dump turned into, plus everything that could not be
// carried across.
type Result struct {
	Hosts     []Host     `json:"hosts"`
	Redirects []Redirect `json:"redirects"`
	Dead      []Dead     `json:"dead_hosts"`
	Streams   []Stream   `json:"streams"`
	Lists     []List     `json:"access_lists"`
	// Skipped names what was found and deliberately not imported, so
	// nobody assumes the migration was complete when it was not.
	Skipped []string `json:"skipped"`
	// Notes are per-item warnings: things imported but changed.
	Notes []string `json:"notes"`
}

type Backend struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

type Location struct {
	Path     string    `json:"path"`
	Scheme   string    `json:"scheme"`
	Backends []Backend `json:"backends"`
	Advanced string    `json:"advanced_config"`
}

type Host struct {
	Domains       []string   `json:"domains"`
	Scheme        string     `json:"scheme"`
	Backends      []Backend  `json:"backends"`
	Websockets    bool       `json:"websockets"`
	BlockExploits bool       `json:"block_exploits"`
	Caching       bool       `json:"caching_enabled"`
	SSLForced     bool       `json:"ssl_forced"`
	HSTS          bool       `json:"hsts_enabled"`
	HSTSSub       bool       `json:"hsts_subdomains"`
	HTTP2         bool       `json:"http2_support"`
	Enabled       bool       `json:"enabled"`
	AccessList    string     `json:"access_list"`
	Advanced      string     `json:"advanced_config"`
	Locations     []Location `json:"locations"`
}

type Redirect struct {
	Domains      []string `json:"domains"`
	Scheme       string   `json:"forward_scheme"`
	ForwardTo    string   `json:"forward_domain_name"`
	Code         int      `json:"forward_http_code"`
	PreservePath bool     `json:"preserve_path"`
	SSLForced    bool     `json:"ssl_forced"`
	Enabled      bool     `json:"enabled"`
}

type Dead struct {
	Domains   []string `json:"domains"`
	SSLForced bool     `json:"ssl_forced"`
	Enabled   bool     `json:"enabled"`
}

type Stream struct {
	IncomingPort int    `json:"incoming_port"`
	ForwardHost  string `json:"forward_host"`
	ForwardPort  int    `json:"forward_port"`
	TCP          bool   `json:"tcp"`
	UDP          bool   `json:"udp"`
	Enabled      bool   `json:"enabled"`
}

type ListClient struct {
	Address   string `json:"address"`
	Directive string `json:"directive"`
}

type ListUser struct {
	Username string `json:"username"`
	// NPM stores these as bcrypt hashes it can replay; RPM stores its
	// own. A hash cannot be re-encoded into another scheme, so users
	// come across without passwords and must be given new ones.
	Password string `json:"password"`
}

type List struct {
	Name       string       `json:"name"`
	SatisfyAny bool         `json:"satisfy_any"`
	PassAuth   bool         `json:"pass_auth"`
	Clients    []ListClient `json:"clients"`
	Users      []ListUser   `json:"users"`
}

// jsonDomains reads NPM's domain_names column, which is a JSON array.
func jsonDomains(s string) []string {
	var out []string
	if strings.TrimSpace(s) == "" {
		return out
	}
	if err := json.Unmarshal([]byte(s), &out); err == nil {
		return out
	}
	// Some dumps hold a bare comma-separated string.
	for _, d := range strings.Split(s, ",") {
		if d = strings.TrimSpace(d); d != "" {
			out = append(out, d)
		}
	}
	return out
}

// deleted reports NPM's soft-delete flag. Rows stay in the table after
// someone removes a host in the interface, so importing without this
// resurrects every site the operator ever deleted.
func deleted(r Row) bool { return r.boolish("is_deleted") }

// Map turns parsed tables into the importable result.
func Map(tables map[string][]Row) (*Result, error) {
	res := &Result{Skipped: []string{}, Notes: []string{}}

	listNames := map[string]string{}
	for _, r := range tables["access_list"] {
		if deleted(r) {
			continue
		}
		l := List{
			Name:       r.str("name"),
			SatisfyAny: r.boolish("satisfy_any"),
			PassAuth:   r.boolish("pass_auth"),
			Clients:    []ListClient{}, Users: []ListUser{},
		}
		if l.Name == "" {
			l.Name = fmt.Sprintf("imported list %s", r.str("id"))
		}
		listNames[r.str("id")] = l.Name
		res.Lists = append(res.Lists, l)
	}
	byName := map[string]*List{}
	for i := range res.Lists {
		byName[res.Lists[i].Name] = &res.Lists[i]
	}
	for _, r := range tables["access_list_client"] {
		if deleted(r) {
			continue
		}
		if l := byName[listNames[r.str("access_list_id")]]; l != nil {
			d := r.str("directive")
			if d != "allow" && d != "deny" {
				d = "allow"
			}
			l.Clients = append(l.Clients, ListClient{Address: r.str("address"), Directive: d})
		}
	}
	authCount := 0
	for _, r := range tables["access_list_auth"] {
		if deleted(r) {
			continue
		}
		if l := byName[listNames[r.str("access_list_id")]]; l != nil {
			l.Users = append(l.Users, ListUser{Username: r.str("username")})
			authCount++
		}
	}
	if authCount > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf(
			"%d access-list user(s) imported WITHOUT passwords: NPM stores a bcrypt hash, "+
				"which cannot be re-encoded, so each needs a new password before the list will admit anyone",
			authCount))
	}

	for _, r := range tables["proxy_host"] {
		if deleted(r) {
			continue
		}
		h := Host{
			Domains:       jsonDomains(r.str("domain_names")),
			Scheme:        orDefault(r.str("forward_scheme"), "http"),
			Backends:      []Backend{{Host: r.str("forward_host"), Port: r.num("forward_port")}},
			Websockets:    r.boolish("allow_websocket_upgrade"),
			BlockExploits: r.boolish("block_exploits"),
			Caching:       r.boolish("caching_enabled"),
			SSLForced:     r.boolish("ssl_forced"),
			HSTS:          r.boolish("hsts_enabled"),
			HSTSSub:       r.boolish("hsts_subdomains"),
			HTTP2:         r.boolish("http2_support"),
			Enabled:       r.str("enabled") == "" || r.boolish("enabled"),
			AccessList:    listNames[r.str("access_list_id")],
			Advanced:      r.str("advanced_config"),
			Locations:     []Location{},
		}
		// NPM's per-path routes, which RPM now has a home for.
		var locs []struct {
			Path          string `json:"path"`
			ForwardScheme string `json:"forward_scheme"`
			ForwardHost   string `json:"forward_host"`
			ForwardPort   int    `json:"forward_port"`
			Advanced      string `json:"advanced_config"`
		}
		if s := r.str("locations"); strings.TrimSpace(s) != "" {
			_ = json.Unmarshal([]byte(s), &locs)
		}
		for _, l := range locs {
			if strings.TrimSpace(l.Path) == "" || l.ForwardHost == "" {
				continue
			}
			h.Locations = append(h.Locations, Location{
				Path: l.Path, Scheme: orDefault(l.ForwardScheme, "http"),
				Backends: []Backend{{Host: l.ForwardHost, Port: l.ForwardPort}},
				Advanced: l.Advanced,
			})
		}
		if len(h.Domains) == 0 || h.Backends[0].Host == "" {
			res.Skipped = append(res.Skipped,
				fmt.Sprintf("proxy host %s: no domain or no backend", r.str("id")))
			continue
		}
		res.Hosts = append(res.Hosts, h)
	}

	for _, r := range tables["redirection_host"] {
		if deleted(r) {
			continue
		}
		code := r.num("forward_http_code")
		if code == 0 {
			code = 301
		}
		res.Redirects = append(res.Redirects, Redirect{
			Domains:   jsonDomains(r.str("domain_names")),
			Scheme:    orDefault(r.str("forward_scheme"), "auto"),
			ForwardTo: r.str("forward_domain_name"), Code: code,
			PreservePath: r.boolish("preserve_path"),
			SSLForced:    r.boolish("ssl_forced"),
			Enabled:      r.str("enabled") == "" || r.boolish("enabled"),
		})
	}

	for _, r := range tables["dead_host"] {
		if deleted(r) {
			continue
		}
		res.Dead = append(res.Dead, Dead{
			Domains:   jsonDomains(r.str("domain_names")),
			SSLForced: r.boolish("ssl_forced"),
			Enabled:   r.str("enabled") == "" || r.boolish("enabled"),
		})
	}

	for _, r := range tables["stream"] {
		if deleted(r) {
			continue
		}
		res.Streams = append(res.Streams, Stream{
			IncomingPort: r.num("incoming_port"),
			ForwardHost:  r.str("forwarding_host"),
			ForwardPort:  r.num("forwarding_port"),
			TCP:          r.boolish("tcp_forwarding"),
			UDP:          r.boolish("udp_forwarding"),
			Enabled:      r.str("enabled") == "" || r.boolish("enabled"),
		})
	}

	// Said out loud rather than passed over in silence.
	if n := countLive(tables["certificate"]); n > 0 {
		res.Skipped = append(res.Skipped, fmt.Sprintf(
			"%d certificate(s): private keys live on the old host's filesystem, not in its database. "+
				"Request them again here, or upload the key and chain from /data/custom_ssl", n))
	}
	if n := countLive(tables["user"]); n > 0 {
		res.Skipped = append(res.Skipped, fmt.Sprintf(
			"%d NPM user account(s): roles and password hashes do not map onto this model; create people here", n))
	}
	sort.Strings(res.Skipped)
	return res, nil
}

func countLive(rows []Row) int {
	n := 0
	for _, r := range rows {
		if !deleted(r) {
			n++
		}
	}
	return n
}

func orDefault(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
