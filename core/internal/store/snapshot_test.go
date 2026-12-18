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
