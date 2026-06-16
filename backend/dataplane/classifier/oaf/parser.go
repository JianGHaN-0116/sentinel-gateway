// Package oaf provides a native Go parser for OpenAppFilter v3.0 feature.cfg files.
// This is used by the data plane for direct feature library loading and hot-reload.
//
// Format: https://www.openappfilter.com
// Each rule is: [proto;sport;dport;host;request;dict;search;ignore]
package oaf

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// AppSignature represents a single application with its classification rules.
type AppSignature struct {
	AppID      string
	AppName    string
	Category   string       // Internal category name (instant_messaging, online_game, etc.)
	RiskLevel  string       // low, medium, high, critical
	Rules      []*MatchRule
	IconData   []byte       // PNG icon bytes (may be nil)
}

// MatchRule is a single identification rule for an application.
type MatchRule struct {
	Proto      string           // tcp, udp, or "" (any)
	SrcPort    string           // source port/range, "" = any
	DstPort    string           // dest port/range, "" = any
	Host       string           // domain/host pattern (substring match)
	HostRegex  *regexp.Regexp   // compiled regex if host starts with ^
	HostNegate bool             // negation prefix with -
	Request    string           // HTTP request path pattern
	Dict       []ByteOffsetPair // L7 byte-offset match pairs
	Search     string           // L7 payload search string (substring)
	Ignore     string           // ignore flag
}

// ByteOffsetPair is a byte-at-offset match rule.
// For example, {Offset: 0x01, Value: 0xf1} means byte at offset 1 must equal 0xf1.
type ByteOffsetPair struct {
	Offset int
	Value  byte
}

// Library is a parsed OpenAppFilter feature library.
type Library struct {
	Version       string
	FormatVersion string
	Author        string
	Copyright     string
	Apps          []*AppSignature
	AppByID       map[string]*AppSignature
	AppByHost     map[string][]*AppSignature // host pattern → apps (for fast lookup)
}

// ClassMap maps OAF internal class IDs to Sentinel categories and risk levels.
var ClassMap = map[string]struct {
	Category  string
	RiskLevel string
	CnName    string
}{
	"1":  {"instant_messaging", "medium", "聊天"},
	"2":  {"online_game", "high", "游戏"},
	"3":  {"short_video", "medium", "视频"},
	"4":  {"shopping", "low", "购物"},
	"5":  {"music_streaming", "low", "音乐"},
	"6":  {"office_collab", "low", "招聘"},
	"7":  {"download", "medium", "下载"},
	"8":  {"social_media", "low", "常用网站"},
	"10": {"cloud_service", "medium", "生活"},
	"11": {"dev_tools", "medium", "工具"},
	"14": {"finance", "high", "金融"},
}

// Parse reads an OpenAppFilter feature.cfg from an io.Reader.
func Parse(r io.Reader) (*Library, error) {
	lib := &Library{
		AppByID:   make(map[string]*AppSignature),
		AppByHost: make(map[string][]*AppSignature),
	}

	var currentClassID string
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 1024*1024), 10*1024*1024) // Support long lines

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		switch {
		case strings.HasPrefix(line, "#version"):
			lib.Version = strings.TrimSpace(strings.TrimPrefix(line, "#version"))
		case strings.HasPrefix(line, "#format"):
			lib.FormatVersion = strings.TrimSpace(strings.TrimPrefix(line, "#format"))
		case strings.HasPrefix(line, "#Author:"):
			lib.Author = strings.TrimPrefix(line, "#Author:")
			if idx := strings.Index(lib.Author, ":"); idx >= 0 {
				lib.Author = strings.TrimSpace(lib.Author[idx+1:])
			}
		case strings.HasPrefix(line, "#class"):
			// #class chat 1 聊天
			parts := strings.Fields(line)
			if len(parts) >= 3 {
				currentClassID = parts[2]
			}
		case strings.HasPrefix(line, "#"):
			continue // comments, format descriptions
		default:
			app, err := parseAppLine(line, currentClassID)
			if err != nil {
				continue // Skip malformed lines
			}
			if app != nil {
				lib.Apps = append(lib.Apps, app)
				lib.AppByID[app.AppID] = app
				// Index by host patterns
				for _, rule := range app.Rules {
					if rule.Host != "" && !rule.HostNegate {
						lib.AppByHost[rule.Host] = append(lib.AppByHost[rule.Host], app)
					}
				}
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan error: %w", err)
	}

	return lib, nil
}

// parseAppLine parses: <app_id> <app_name>:[rule1,rule2,...]
func parseAppLine(line string, classID string) (*AppSignature, error) {
	// Find the colon-bracket pattern
	idx := strings.Index(line, ":[")
	if idx < 0 {
		return nil, fmt.Errorf("no rule delimiter found")
	}

	// Extract app ID and name
	prefix := strings.TrimSpace(line[:idx])
	spaceIdx := strings.Index(prefix, " ")
	if spaceIdx < 0 {
		return nil, fmt.Errorf("no app name found")
	}

	appID := strings.TrimSpace(prefix[:spaceIdx])
	appName := strings.TrimSpace(prefix[spaceIdx+1:])

	// Extract rules string
	rulesStr := line[idx+2:] // Skip ":["
	if strings.HasSuffix(rulesStr, "]") {
		rulesStr = rulesStr[:len(rulesStr)-1]
	}

	// Determine category from class
	classInfo, ok := ClassMap[classID]
	category := "unknown"
	riskLevel := "medium"
	if ok {
		category = classInfo.Category
		riskLevel = classInfo.RiskLevel
	}

	app := &AppSignature{
		AppID:     appID,
		AppName:   appName,
		Category:  category,
		RiskLevel: riskLevel,
	}

	// Parse each rule
	ruleParts := strings.Split(rulesStr, ",")
	for _, rp := range ruleParts {
		rp = strings.TrimSpace(rp)
		if rp == "" {
			continue
		}
		rule, err := parseRule(rp)
		if err != nil {
			continue
		}
		if rule != nil {
			app.Rules = append(app.Rules, rule)
		}
	}

	return app, nil
}

// parseRule parses: [proto;sport;dport;host;request;dict;search;ignore]
func parseRule(ruleStr string) (*MatchRule, error) {
	ruleStr = strings.TrimSpace(ruleStr)
	if strings.HasPrefix(ruleStr, "[") && strings.HasSuffix(ruleStr, "]") {
		ruleStr = ruleStr[1 : len(ruleStr)-1]
	}

	parts := strings.Split(ruleStr, ";")
	// Pad to exactly 8 fields
	for len(parts) < 8 {
		parts = append(parts, "")
	}

	rule := &MatchRule{
		Proto:   strings.TrimSpace(parts[0]),
		SrcPort: strings.TrimSpace(parts[1]),
		DstPort: strings.TrimSpace(parts[2]),
	}

	// Host pattern (field 3)
	hostRaw := strings.TrimSpace(parts[3])
	if hostRaw != "" {
		if strings.HasPrefix(hostRaw, "-") && len(hostRaw) > 1 {
			rule.HostNegate = true
			rule.Host = hostRaw[1:]
		} else if strings.HasPrefix(hostRaw, "^") {
			re, err := regexp.Compile(hostRaw)
			if err == nil {
				rule.HostRegex = re
			}
			rule.Host = hostRaw
		} else {
			rule.Host = hostRaw
		}
	}

	// Request/URI pattern (field 4)
	rule.Request = strings.TrimSpace(parts[4])

	// Dict byte-offset pairs (field 5): "01:f1|02:03"
	dictRaw := strings.TrimSpace(parts[5])
	if dictRaw != "" {
		for _, entry := range strings.Split(dictRaw, "|") {
			entry = strings.TrimSpace(entry)
			pair := strings.Split(entry, ":")
			if len(pair) == 2 {
				offset, err1 := strconv.ParseInt(strings.TrimSpace(pair[0]), 16, 32)
				value, err2 := strconv.ParseUint(strings.TrimSpace(pair[1]), 16, 8)
				if err1 == nil && err2 == nil {
					rule.Dict = append(rule.Dict, ByteOffsetPair{
						Offset: int(offset),
						Value:  byte(value),
					})
				}
			}
		}
	}

	// Search string (field 6)
	rule.Search = strings.TrimSpace(parts[6])

	// Ignore (field 7)
	if len(parts) > 7 {
		rule.Ignore = strings.TrimSpace(parts[7])
	}

	// A rule must have at least one matching criterion
	if rule.Host == "" && len(rule.Dict) == 0 && rule.Search == "" &&
		rule.DstPort == "" && rule.Request == "" {
		return nil, fmt.Errorf("empty rule")
	}

	return rule, nil
}

// Match checks whether a given host + port + payload matches this rule.
func (r *MatchRule) Match(host string, port uint16, payload []byte) bool {
	// Proto check (if rule specifies proto)
	// (called externally with known protocol)

	// Port check
	if r.DstPort != "" {
		if !matchPort(r.DstPort, port) {
			return false
		}
	}

	// Host check
	if r.Host != "" {
		matched := matchHost(r.Host, r.HostRegex, host)
		if r.HostNegate {
			if matched {
				return false
			}
		} else if !matched {
			return false
		}
	}

	// Dict byte-offset check
	if len(r.Dict) > 0 {
		for _, pair := range r.Dict {
			if pair.Offset >= len(payload) || payload[pair.Offset] != pair.Value {
				return false
			}
		}
	}

	// Search string check
	if r.Search != "" {
		if !strings.Contains(string(payload), r.Search) {
			return false
		}
	}

	return true
}

// PrimaryMatcherType returns the dominant matching category for this rule.
func (r *MatchRule) PrimaryMatcherType() string {
	if len(r.Dict) > 0 {
		return "l7_payload"
	}
	if r.Host != "" {
		return "domain"
	}
	if r.DstPort != "" {
		return "port"
	}
	if r.Search != "" {
		return "l7_payload"
	}
	if r.Request != "" {
		return "url"
	}
	return "unknown"
}

// ─── Helper functions ─────────────────────────────────────────────────

func matchPort(rulePort string, actualPort uint16) bool {
	if strings.Contains(rulePort, "-") {
		parts := strings.SplitN(rulePort, "-", 2)
		min, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		max, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 == nil && err2 == nil {
			p := int(actualPort)
			return p >= min && p <= max
		}
		return false
	}

	port, err := strconv.Atoi(rulePort)
	if err != nil {
		return false
	}
	return int(actualPort) == port
}

func matchHost(pattern string, re *regexp.Regexp, actual string) bool {
	if actual == "" {
		return false
	}

	// Try regex first
	if re != nil {
		return re.MatchString(actual)
	}

	// Substring match (case-insensitive)
	return strings.Contains(strings.ToLower(actual), strings.ToLower(pattern))
}

// TotalRules returns the total number of rules across all apps.
func (lib *Library) TotalRules() int {
	n := 0
	for _, app := range lib.Apps {
		n += len(app.Rules)
	}
	return n
}
