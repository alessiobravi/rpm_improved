package crowdsec

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// Why an address was banned.
//
// A decision says an address is refused. It does not say what it did, and
// until now finding that out meant a shell: `cscli alerts list --ip`, then
// `cscli alerts inspect <id> -d` to read the rule ids out of the event meta.
// That is the twenty minutes a false positive costs, and none of it needs
// judgement -- only the decision at the end does.

// Alert is one reason a decision exists.
type Alert struct {
	ID        int64  `json:"id"`
	CreatedAt string `json:"created_at"`
	Scenario  string `json:"scenario"`
	Message   string `json:"message"`
	SourceIP  string `json:"source_ip"`
	SourceAS  string `json:"source_as,omitempty"`
	SourceCC  string `json:"source_cc,omitempty"`
	Events    int    `json:"events_count"`
	// What the request was, when the alert came from AppSec.
	URI    string `json:"uri,omitempty"`
	Method string `json:"method,omitempty"`
	Host   string `json:"host,omitempty"`
	// The rules that matched, most interesting first.
	Rules []Rule `json:"rules,omitempty"`
}

// Rule is one rule that fired.
type Rule struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	// Why this rule is worth knowing about, where we know.
	Note string `json:"note,omitempty"`
}

// notes carries what an operator would otherwise have to go and learn.
// Deliberately short: the point is to stop somebody reading a rule id as a
// verdict when it is a well-known false positive.
var notes = map[string]struct{ name, note string }{
	"942100": {"SQL injection via libinjection",
		"The most prolific false positive in the CRS. libinjection matches strings that merely resemble SQL, which ordinary API payloads routinely do."},
	"949110": {"Inbound anomaly score exceeded",
		"Not a finding of its own: it fires because other rules added up past the threshold. Look at what else matched."},
	"980170": {"Anomaly score correlation",
		"Reporting, not a decision."},
	"901340": {"Initialisation", "Scoring setup; always present."},
	"911100": {"Method not allowed by policy",
		"The request used a verb the policy does not list for that path."},
	"932100": {"Remote command execution",
		"Shell syntax in a parameter. Trips on legitimate text containing shell metacharacters."},
	"930100": {"Path traversal",
		"Trips on encoded paths and on parameters that legitimately contain '../'."},
	"920420": {"Content-Type not allowed",
		"The request body's type is not in the allowed list."},
}

// Explain returns the alerts behind an address's ban, newest first.
func (c *Client) Explain(ctx context.Context, ip string, limit int) ([]Alert, error) {
	if limit <= 0 || limit > 50 {
		limit = 10
	}
	tok, err := c.jwt(ctx)
	if err != nil {
		return nil, err
	}
	u := fmt.Sprintf("%s/v1/alerts?ip=%s&limit=%d",
		c.BaseURL, url.QueryEscape(ip), limit)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the local API answered %s asking for alerts", resp.Status)
	}
	var raw []struct {
		ID        int64  `json:"id"`
		CreatedAt string `json:"created_at"`
		Scenario  string `json:"scenario"`
		Message   string `json:"message"`
		EventsCnt int    `json:"events_count"`
		Source    struct {
			IP    string `json:"ip"`
			AS    string `json:"as_name"`
			Cn    string `json:"cn"`
			Value string `json:"value"`
		} `json:"source"`
		Events []struct {
			Meta []struct {
				Key   string `json:"key"`
				Value string `json:"value"`
			} `json:"meta"`
		} `json:"events"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&raw); err != nil {
		return nil, err
	}

	out := make([]Alert, 0, len(raw))
	for _, a := range raw {
		al := Alert{
			ID: a.ID, CreatedAt: a.CreatedAt, Scenario: a.Scenario,
			Message: a.Message, Events: a.EventsCnt,
			SourceIP: firstNonEmpty(a.Source.IP, a.Source.Value),
			SourceAS: a.Source.AS, SourceCC: a.Source.Cn,
		}
		seen := map[string]bool{}
		for _, e := range a.Events {
			for _, m := range e.Meta {
				switch m.Key {
				case "target_uri", "uri", "http_path":
					if al.URI == "" {
						al.URI = m.Value
					}
				case "http_verb", "method":
					if al.Method == "" {
						al.Method = m.Value
					}
				case "target_host", "http_host", "host":
					if al.Host == "" {
						al.Host = m.Value
					}
				case "rule_ids", "matched_rules", "inband_rules", "outofband_rules":
					for _, id := range splitIDs(m.Value) {
						if !seen[id] {
							seen[id] = true
							al.Rules = append(al.Rules, describe(id))
						}
					}
				}
			}
		}
		// The rule that explains the ban is rarely the one that fires
		// last, so put the ones with something to say first.
		sort.SliceStable(al.Rules, func(i, j int) bool {
			return al.Rules[i].Note != "" && al.Rules[j].Note == ""
		})
		out = append(out, al)
	}
	return out, nil
}

func describe(id string) Rule {
	if n, ok := notes[id]; ok {
		return Rule{ID: id, Name: n.name, Note: n.note}
	}
	return Rule{ID: id}
}

// splitIDs reads the several shapes CrowdSec writes rule ids in: a JSON
// array, a comma list, or a bare value.
func splitIDs(v string) []string {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	if strings.HasPrefix(v, "[") {
		var arr []any
		if json.Unmarshal([]byte(v), &arr) == nil {
			out := make([]string, 0, len(arr))
			for _, x := range arr {
				switch t := x.(type) {
				case string:
					out = append(out, t)
				case float64:
					out = append(out, strconv.FormatInt(int64(t), 10))
				}
			}
			return out
		}
	}
	parts := strings.FieldsFunc(v, func(r rune) bool {
		return r == ',' || r == ' ' || r == ';'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.Trim(p, `"'`); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}
