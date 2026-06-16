package oaf

import (
	"os"
	"testing"
)

func TestParseRealFeatureLibrary(t *testing.T) {
	// This test reads the real feature library and validates parsing.
	// Set SENTINEL_FEATURE_LIB_PATH to point to the .cfg file.
	path := os.Getenv("SENTINEL_FEATURE_LIB_PATH")
	if path == "" {
		path = "../../../../database/feature_library/feature_extracted/feature.cfg"
	}

	f, err := os.Open(path)
	if err != nil {
		t.Skipf("Feature library not found at %s (set SENTINEL_FEATURE_LIB_PATH): %v", path, err)
		return
	}
	defer f.Close()

	lib, err := Parse(f)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	t.Logf("Version: %s", lib.Version)
	t.Logf("Format: %s", lib.FormatVersion)
	t.Logf("Total apps: %d", len(lib.Apps))
	t.Logf("Total rules: %d", lib.TotalRules())

	// Every app should have at least one rule
	for _, app := range lib.Apps {
		if len(app.Rules) == 0 {
			t.Errorf("App %s (%s) has zero rules", app.AppID, app.AppName)
		}
		if app.AppID == "" {
			t.Errorf("App has empty ID")
		}
		if app.Category == "" || app.Category == "unknown" {
			// Some apps may not be in our class map — that's OK for now
			t.Logf("App %s (%s) has unknown category (class may not be mapped)", app.AppID, app.AppName)
		}
	}

	// Verify known apps
	checkApp := func(id, name string) {
		app, ok := lib.AppByID[id]
		if !ok {
			t.Errorf("Expected app %s (%s) not found", id, name)
			return
		}
		if app.AppName != name {
			t.Errorf("App %s: expected name %q, got %q", id, name, app.AppName)
		}
	}

	checkApp("1002", "微信")
	checkApp("3001", "抖音")
	checkApp("2001", "王者荣耀")
	checkApp("4001", "淘宝")
	checkApp("8087", "github")
	checkApp("10049", "DeepSeek")

	// Verify host indexing
	if len(lib.AppByHost) == 0 {
		t.Error("AppByHost index is empty")
	}

	t.Logf("Unique host patterns: %d", len(lib.AppByHost))
}

func TestParseRule(t *testing.T) {
	tests := []struct {
		input     string
		wantHost  string
		wantPort  string
		wantDict  int
		wantError bool
	}{
		{"tcp;;;weixin.qq;;", "weixin.qq", "", 0, false},
		{"tcp;;80;;/mmtls;", "", "80", 0, false},
		{"tcp;;443;github.com;;", "github.com", "443", 0, false},
		{"tcp;;6000-9000;;;00:33|01:66|02:00|03:0a", "", "6000-9000", 4, false},
		{"tcp;;;;;01:f1|02:03", "", "", 2, false},
		{"udp;;443;;;09:51|10:30|11:34", "", "443", 3, false},
		{"tcp;;;taobao;;", "taobao", "", 0, false},
		{"tcp;;80;;^/pull.*.douyincdn.com;", "", "80", 0, false},
		{"tcp;;;www.baidu.com;;", "www.baidu.com", "", 0, false},
		{"", "", "", 0, true}, // Empty rule
	}

	for _, tt := range tests {
		rule, err := parseRule(tt.input)
		if tt.wantError {
			if err == nil && rule != nil {
				t.Errorf("parseRule(%q): expected nil/error, got rule", tt.input)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseRule(%q): unexpected error: %v", tt.input, err)
			continue
		}
		if rule == nil {
			t.Errorf("parseRule(%q): returned nil rule", tt.input)
			continue
		}
		if rule.Host != tt.wantHost {
			t.Errorf("parseRule(%q): host = %q, want %q", tt.input, rule.Host, tt.wantHost)
		}
		if rule.DstPort != tt.wantPort {
			t.Errorf("parseRule(%q): port = %q, want %q", tt.input, rule.DstPort, tt.wantPort)
		}
		if len(rule.Dict) != tt.wantDict {
			t.Errorf("parseRule(%q): dict count = %d, want %d", tt.input, len(rule.Dict), tt.wantDict)
		}
	}
}

func TestMatchHost(t *testing.T) {
	tests := []struct {
		pattern string
		actual  string
		want    bool
	}{
		{"weixin.qq", "weixin.qq.com", true},
		{"weixin.qq", "cdn.weixin.qq.com", true},
		{"douyin", "www.douyin.com", true},
		{"douyin", "some.douyin.cdn.net", true},
		{"taobao", "taobao.com", true},
		{"github.com", "github.com", true},
		{"github.com", "api.github.com", true},
		{"github.com", "gitlab.com", false},
		{"", "anything", false},
	}

	for _, tt := range tests {
		got := matchHost(tt.pattern, nil, tt.actual)
		if got != tt.want {
			t.Errorf("matchHost(%q, %q) = %v, want %v", tt.pattern, tt.actual, got, tt.want)
		}
	}
}

func TestMatchPort(t *testing.T) {
	tests := []struct {
		rulePort string
		actual   uint16
		want     bool
	}{
		{"80", 80, true},
		{"443", 443, true},
		{"443", 80, false},
		{"6000-9000", 7000, true},
		{"6000-9000", 5000, false},
		{"6000-9000", 9000, true},
		{"6000-9000", 6000, true},
	}

	for _, tt := range tests {
		got := matchPort(tt.rulePort, tt.actual)
		if got != tt.want {
			t.Errorf("matchPort(%q, %d) = %v, want %v", tt.rulePort, tt.actual, got, tt.want)
		}
	}
}
