package store

import (
	"strings"
	"testing"
)

// A cancel puts configuration back. It must not put the installation
// back with it.
//
// This is the eighteen-hour defect, written down: tenant_setting was
// restored whole, so pressing Discard changes after editing a proxy host
// reverted siem_enabled to whatever it had been at the last apply, and
// the event feed stopped with nothing logged anywhere. The columns below
// are the contract -- what renders may be reverted, what configures the
// installation may not.
func TestCancelRestoresConfigurationNotTheInstallation(t *testing.T) {
	var entry *struct {
		Name    string
		Scope   string
		Columns []string
	}
	for i := range configTables {
		if configTables[i].Name == "tenant_setting" {
			entry = &configTables[i]
		}
	}
	if entry == nil {
		t.Fatal("tenant_setting is not in configTables; a cancel would not revert the allowlist")
	}
	if len(entry.Columns) == 0 {
		t.Fatal("tenant_setting is restored whole: a cancel would revert SIEM forwarding, " +
			"ACME and the status page along with the configuration")
	}

	has := func(c string) bool {
		for _, got := range entry.Columns {
			if got == c {
				return true
			}
		}
		return false
	}

	// Reverted by a cancel, because these reach the rendered config.
	for _, c := range []string{
		"global_allowlist", "trusted_proxies", "waf_fail_mode",
		"waf_fail_open_ms", "geoip_database",
	} {
		if !has(c) {
			t.Errorf("%s renders, so a cancel must put it back; it is not in the list", c)
		}
	}

	// Never reverted by a cancel: nothing here renders, and none of it
	// is waiting on an apply.
	for _, c := range []string{
		"siem_enabled", "siem_file", "siem_host", "siem_port",
		"siem_protocol", "siem_audit",
		"acme_enabled", "acme_email", "acme_directory",
		"status_page_enabled", "status_page_title",
		"trial_enabled", "trial_seconds",
	} {
		if has(c) {
			t.Errorf("%s is not configuration; a cancel must leave it alone", c)
		}
	}
}

// The restore builds SQL by hand, so the column names have to be names.
func TestRestoredColumnsAreBareIdentifiers(t *testing.T) {
	for _, c := range tenantSettingConfigColumns {
		if c == "" || strings.ContainsAny(c, " \t\"';()--") {
			t.Errorf("%q is not a bare column name and is interpolated into SQL", c)
		}
	}
}

// Per-host WAF intent must be in the restored set, and it must come
// after the host it hangs off.
//
// It was absent, and absence was not neutral: proxy_host.id cascades to
// waf_policy, so a cancel deleted the hosts, took every policy row with
// them, put the hosts back and left the rows gone. A host with no
// profile then resolved to mode "inactive" -- the WAF stopped
// inspecting it -- with no audit event, no diff, and a cancel that
// reported success. Verified on a running host before this was written:
// one policy row, a pending edit to a DIFFERENT host, cancel, no rows.
func TestWAFPolicyIsRestoredAndComesAfterItsHost(t *testing.T) {
	host, policy := -1, -1
	for i, ct := range configTables {
		switch ct.Name {
		case "proxy_host":
			host = i
		case "waf_policy":
			policy = i
		}
	}
	if policy < 0 {
		t.Fatal("waf_policy is not restored: a cancel cascades it away and puts nothing back, " +
			"leaving hosts with no WAF row and mode inactive")
	}
	if host < 0 {
		t.Fatal("proxy_host is not in configTables")
	}
	if policy < host {
		t.Errorf("waf_policy is restored at %d, before its host at %d; "+
			"the insert would violate the foreign key", policy, host)
	}
	if len(configTables[policy].Columns) != 0 {
		t.Error("waf_policy must be restored as whole rows, not by column")
	}
}

// Everything that cascades from a restored parent has to be restored
// too, or the restore destroys it. This is the general form of the
// waf_policy defect, so a table added later cannot repeat it silently.
func TestCascadingChildrenOfRestoredTablesAreRestored(t *testing.T) {
	// Children that proxy_host cascades to, from 0001_init.sql onward.
	// A new ON DELETE CASCADE reference to a restored table belongs here
	// and in configTables, or a cancel deletes rows nothing puts back.
	cascades := map[string][]string{
		"proxy_host": {"waf_policy", "proxy_host_location", "placement"},
	}
	in := func(name string) bool {
		for _, ct := range configTables {
			if ct.Name == name {
				return true
			}
		}
		return false
	}
	for parent, children := range cascades {
		if !in(parent) {
			continue // not restored, so its delete never runs
		}
		for _, c := range children {
			if !in(c) {
				t.Errorf("%s is deleted when %s is restored and nothing puts it back", c, parent)
			}
		}
	}
}
