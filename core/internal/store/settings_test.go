package store

import (
	"strings"
	"testing"
)

// TestForwardingDestinations guards the rule that a save has to accept
// the transport the product actually documents.
//
// Wazuh 5.0 removed the syslog receiver, so an agent reading a file is
// the only way into a 5.0 manager -- and this validation demanded a
// collector ADDRESS whenever forwarding was on. An operator following
// our own integration guide (switch it on, name the event file, press
// Test) was refused and told to supply a network collector that does
// not exist on their manager. The integration shipped, was reviewed by
// its intended users across five rounds, and nobody tried the one path
// through the panel that an operator would actually take.
//
// Enabled with neither destination is still refused: that one really
// is forwarding to nowhere.
func TestForwardingDestinations(t *testing.T) {
	str := func(s string) *string { return &s }
	yes := true

	cases := []struct {
		name   string
		host   *string
		file   *string
		refuse bool
	}{
		{"file only -- the Wazuh 5.0 path", str(""), str("/var/log/rpm/events.json"), false},
		{"file only, host never sent", nil, str("/var/log/rpm/events.json"), false},
		{"address only -- syslog, 4.x and Graylog", str("wazuh.example.net"), str(""), false},
		{"both", str("wazuh.example.net"), str("/var/log/rpm/events.json"), false},
		{"neither -- forwarding to nowhere", str(""), str(""), true},
		{"neither, nothing sent at all", nil, nil, true},
		{"whitespace is not a destination", str("  "), str("  "), true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := TenantSettings{
				WAFFailMode: "closed",
				SIEMEnabled: &yes,
				SIEMHost:    c.host,
				SIEMFile:    c.file,
			}
			_, err := in.Validate()
			refused := err != nil && strings.Contains(err.Error(), "somewhere to go")

			if c.refuse && !refused {
				t.Fatalf("expected a refusal, got %v", err)
			}
			if !c.refuse && refused {
				t.Fatalf("a valid destination was refused: %v", err)
			}
		})
	}
}
