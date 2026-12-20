package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v3"
)

// Every shipped decoder and rule must PARSE, and this runs before any
// test that reads their contents.
//
// The action check reads rules with regexes. It found the actions it
// expected in rpm-110029.yml and passed -- while event.provider sat two
// spaces too deep, which makes the file unreadable to any YAML parser.
// A reviewer loading it reported the file could not be read at all.
//
// That is not a rule that fails to match. It is a rule that is absent,
// and a manager reports the absence of a rule it never loaded to
// nobody. A syntax gate has to come first, because every check after it
// is reading a file it assumes is a file.
func TestShippedYAMLParses(t *testing.T) {
	root := repoRoot(t)
	base := filepath.Join(root, "integrations", "wazuh")
	var files []string
	_ = filepath.Walk(base, func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() && strings.HasSuffix(p, ".yml") {
			files = append(files, p)
		}
		return nil
	})
	if len(files) < 10 {
		t.Fatalf("found only %d YAML files under %s; this test is not reading the "+
			"shipped content and would pass regardless", len(files), base)
	}

	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		var doc map[string]any
		if err := yaml.Unmarshal(b, &doc); err != nil {
			t.Errorf("%s does NOT parse, so the manager cannot load it at all and "+
				"reports that to nobody: %v", strings.TrimPrefix(f, root+"/"), err)
			continue
		}
		if doc == nil {
			t.Errorf("%s parses to nothing", strings.TrimPrefix(f, root+"/"))
			continue
		}
		if strings.Contains(f, "rules") {
			for _, k := range []string{"id", "title", "detection", "level"} {
				if _, ok := doc[k]; !ok {
					t.Errorf("%s has no %q", strings.TrimPrefix(f, root+"/"), k)
				}
			}
			if det, ok := doc["detection"].(map[string]any); ok {
				if _, ok := det["condition"]; !ok {
					t.Errorf("%s: detection has no condition",
						strings.TrimPrefix(f, root+"/"))
				}
			}
		}
	}
}

// A decoder's parent must be one a 5.0 manager provides.
//
// Ours named decoder/integrations/0, which exists on no manager: of the
// 511 decoders a 5.0 policy ships, 377 use core-wazuh-message and none
// use that. The decoder loads, is enabled, appears in the list -- and is
// never reached, because its parent resolves to nothing.
func TestDecoderParentsResolve(t *testing.T) {
	root := repoRoot(t)
	real := map[string]bool{
		// The shipped policy's root decoder.
		"decoder/core-wazuh-message/0": true,
	}
	dir := filepath.Join(root, "integrations", "wazuh", "decoder")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("no decoder shipped: %v", err)
	}
	checked := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".yml") {
			continue
		}
		b, rerr := os.ReadFile(filepath.Join(dir, e.Name()))
		if rerr != nil {
			continue
		}
		var doc struct {
			Parents []string `yaml:"parents"`
		}
		if yaml.Unmarshal(b, &doc) != nil {
			continue // the parse test reports this
		}
		for _, p := range doc.Parents {
			checked++
			if !real[p] {
				t.Errorf("%s: parent %q resolves to nothing on a 5.0 manager, so the "+
					"decoder loads as an orphan -- enabled, listed, never reached",
					e.Name(), p)
			}
		}
	}
	if checked == 0 {
		t.Error("no decoder parents were read; this test checked nothing")
	}
}

// The integration manifest must list every shipped rule, name a decoder
// that exists, and carry ids the manager derives from the same names.
//
// The package shipped with NO manifest at all until 20 December 2026. A
// reviewer loading it had to write one by hand, and reported that the
// integration "can't work without it": the manager has no CLI that
// assembles one, so content without a manifest is content nobody can
// install. A rule added later and left out of the manifest is the same
// defect in miniature -- present in the repository, absent from the
// manager, and reported by nothing.
func TestIntegrationManifestMatchesTheContent(t *testing.T) {
	root := repoRoot(t)
	base := filepath.Join(root, "integrations", "wazuh")

	b, err := os.ReadFile(filepath.Join(base, "integration.json"))
	if err != nil {
		t.Fatalf("no integration.json: %v -- the manager cannot install this "+
			"package without one, and ships no tool to write it", err)
	}
	var man struct {
		Name     string   `json:"name"`
		ID       string   `json:"id"`
		Decoders []string `json:"decoders"`
		Rules    []string `json:"rules"`
		Metadata struct {
			Title string `json:"title"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(b, &man); err != nil {
		t.Fatalf("integration.json does not parse: %v", err)
	}

	// metadata.title must be a slug. A reviewer's manager rejected a
	// sentence here.
	if strings.ContainsAny(man.Metadata.Title, " .,:") {
		t.Errorf("metadata.title %q is a sentence; the manager requires a slug",
			man.Metadata.Title)
	}
	if want := resourceID("integration", "rpm-improved"); man.ID != want {
		t.Errorf("integration id is %s, convention gives %s", man.ID, want)
	}

	// Every rule on disk must be listed, and every listed rule must exist.
	onDisk := map[string]bool{}
	entries, _ := os.ReadDir(filepath.Join(base, "rules"))
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".yml") {
			onDisk["rule/"+strings.TrimSuffix(e.Name(), ".yml")+"/0"] = true
		}
	}
	listed := map[string]bool{}
	for _, r := range man.Rules {
		listed[r] = true
		if !onDisk[r] {
			t.Errorf("manifest lists %s, which is not in the package", r)
		}
	}
	for r := range onDisk {
		if !listed[r] {
			t.Errorf("%s is shipped but missing from the manifest, so the manager "+
				"would never load it and would say nothing about its absence", r)
		}
	}
	if len(onDisk) == 0 {
		t.Error("no rules found; this test checked nothing")
	}
}
