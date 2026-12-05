// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
)

func ip(n int) *int { return &n }

func TestSettingsValidate(t *testing.T) {
	t.Parallel()
	good := PanelSettings{ProfileID: "pjlink", Transport: "lan", Host: "192.168.1.20:4352", SetID: 0}
	if err := good.Validate(); err != nil {
		t.Fatalf("baseline panel: %v", err)
	}
	cases := []struct {
		name string
		s    Settings
		ok   bool
	}{
		{"empty", Settings{}, true},
		{"heartbeat 15", Settings{HeartbeatS: 15}, true},
		{"heartbeat 600", Settings{HeartbeatS: 600}, true},
		{"heartbeat 14", Settings{HeartbeatS: 14}, false},
		{"heartbeat 601", Settings{HeartbeatS: 601}, false},
		{"heartbeat negative", Settings{HeartbeatS: -1}, false},
		{"volume 0", Settings{Volume: ip(0)}, true},
		{"volume 100", Settings{Volume: ip(100)}, true},
		{"volume 101", Settings{Volume: ip(101)}, false},
		{"volume -1", Settings{Volume: ip(-1)}, false},
		{"zone", Settings{Timezone: "Australia/Sydney"}, true},
		{"zone UTC", Settings{Timezone: "UTC"}, true},
		{"zone traversal", Settings{Timezone: "../etc/passwd"}, false},
		{"zone space", Settings{Timezone: "Not A Zone"}, false},
		{"on_off ok", Settings{OnOff: []OnOff{{Days: "mon,tue", On: "07:00", Off: "22:00"}}}, true},
		{"on_off every day, overnight", Settings{OnOff: []OnOff{{On: "22:00", Off: "06:30"}}}, true},
		{"on_off hour 24", Settings{OnOff: []OnOff{{On: "24:00", Off: "22:00"}}}, false},
		{"on_off minute 60", Settings{OnOff: []OnOff{{On: "07:60", Off: "22:00"}}}, false},
		{"on_off no zero pad", Settings{OnOff: []OnOff{{On: "7:00", Off: "22:00"}}}, false},
		{"on_off empty off", Settings{OnOff: []OnOff{{On: "07:00"}}}, false},
		{"on_off same", Settings{OnOff: []OnOff{{On: "07:00", Off: "07:00"}}}, false},
		{"on_off bad day", Settings{OnOff: []OnOff{{Days: "mon,funday", On: "07:00", Off: "22:00"}}}, false},
		{"on_off repeated day", Settings{OnOff: []OnOff{{Days: "mon,mon", On: "07:00", Off: "22:00"}}}, false},
		{"on_off too many", Settings{OnOff: make([]OnOff, MaxOnOff+1)}, false},
		{"panel ok", Settings{Panel: &good}, true},
		{"panel bad", Settings{Panel: &PanelSettings{Transport: "lan"}}, false},
	}
	for _, c := range cases {
		if err := c.s.Validate(); (err == nil) != c.ok {
			t.Errorf("%s: err %v", c.name, err)
		}
	}
	if (Settings{}).Heartbeat() != 60 || (Settings{HeartbeatS: 30}).Heartbeat() != 30 {
		t.Error("Heartbeat default")
	}
}

func TestPanelSettingsValidate(t *testing.T) {
	t.Parallel()
	lan := PanelSettings{ProfileID: "pjlink", Transport: "lan", Host: "192.168.1.20:4352"}
	with := func(f func(p *PanelSettings)) PanelSettings { p := lan; f(&p); return p }
	cases := []struct {
		name string
		p    PanelSettings
		ok   bool
	}{
		{"lan ok", lan, true},
		{"lan public host", with(func(p *PanelSettings) { p.Host = "8.8.8.8:4352" }), false},
		{"lan loopback", with(func(p *PanelSettings) { p.Host = "127.0.0.1:4352" }), false},
		{"lan link-local metadata", with(func(p *PanelSettings) { p.Host = "169.254.169.254:4352" }), false},
		{"lan name", with(func(p *PanelSettings) { p.Host = "panel.local:4352" }), false},
		{"lan no port", with(func(p *PanelSettings) { p.Host = "192.168.1.20" }), false},
		{"lan not canonical", with(func(p *PanelSettings) { p.Host = "192.168.001.20:4352" }), false},
		{"lan wrong control port", with(func(p *PanelSettings) { p.Host = "192.168.1.20:4353" }), false},
		{"lan port set", with(func(p *PanelSettings) { p.Port = "COM3" }), false},
		{"lan baud set", with(func(p *PanelSettings) { p.Baud = 9600 }), false},
		{"unknown builtin", with(func(p *PanelSettings) { p.ProfileID = "nope" }), false},
		{"no profile", with(func(p *PanelSettings) { p.ProfileID = "" }), false},
		{"both profiles", with(func(p *PanelSettings) { p.Profile = json.RawMessage(`{}`) }), false},
		{"inline junk", with(func(p *PanelSettings) { p.ProfileID = ""; p.Profile = json.RawMessage(`{"id":"x"}`) }), false},
		{"inline not json", with(func(p *PanelSettings) { p.ProfileID = ""; p.Profile = json.RawMessage(`[`) }), false},
		{"bad transport", with(func(p *PanelSettings) { p.Transport = "usb" }), false},
		{"set id out of range", with(func(p *PanelSettings) { p.SetID = 1 << 20 }), false},
		{"extra ports too many", with(func(p *PanelSettings) { p.ExtraPorts = make([]int, 17) }), false},
		{"extra port zero", with(func(p *PanelSettings) { p.ExtraPorts = []int{0} }), false},
	}
	for _, c := range cases {
		if err := c.p.Validate(); (err == nil) != c.ok {
			t.Errorf("%s: err %v", c.name, err)
		}
	}
}

func TestPanelSettingsSerialAndInline(t *testing.T) {
	t.Parallel()
	const serialID = "samsung-mdc"
	prof, err := PanelSettings{ProfileID: serialID}.ResolveProfile()
	if err != nil || prof.Transport.Serial == nil {
		t.Fatalf("built-in %s: %v", serialID, err)
	}
	bauds := prof.Transport.Serial.Bauds
	ok := PanelSettings{ProfileID: serialID, Transport: "serial", Port: "/dev/ttyUSB0", Baud: bauds[0], SetID: prof.SetID.Min}
	if err := ok.Validate(); err != nil {
		t.Fatalf("serial: %v", err)
	}
	for name, port := range map[string]string{"com": "COM3", "empty": "", "traversal": "/dev/../etc/x", "outside dev": "/tmp/x", "com0": "COM0", "com257": "COM257", "com leading zero": "COM03"} {
		p := ok
		p.Port = port
		if err := p.Validate(); (err == nil) != (name == "com") {
			t.Errorf("port %s (%q): %v", name, port, err)
		}
	}
	bad := ok
	bad.Baud = 1
	if bad.Validate() == nil {
		t.Error("baud 1 accepted")
	}
	bad = ok
	bad.Host = "192.168.1.1:4352"
	if bad.Validate() == nil {
		t.Error("host on serial accepted")
	}
	// The same profile, inline.
	raw, err := json.Marshal(prof)
	if err != nil {
		t.Fatal(err)
	}
	inline := ok
	inline.ProfileID, inline.Profile = "", raw
	if err := inline.Validate(); err != nil {
		t.Errorf("inline: %v", err)
	}
}

func TestAppValidate(t *testing.T) {
	t.Parallel()
	hash := strings.Repeat("ab", 32)
	cases := []struct {
		name string
		a    App
		ok   bool
	}{
		{"none", App{Kind: AppNone}, true},
		{"url https", App{Kind: AppURL, URL: "https://example.com/app"}, true},
		{"url http", App{Kind: AppURL, URL: "http://10.0.0.5:8080/"}, true},
		{"url ftp", App{Kind: AppURL, URL: "ftp://example.com/"}, false},
		{"url file", App{Kind: AppURL, URL: "file:///etc/passwd"}, false},
		{"url javascript", App{Kind: AppURL, URL: "javascript:alert(1)"}, false},
		{"url empty", App{Kind: AppURL}, false},
		{"url no host", App{Kind: AppURL, URL: "https:///x"}, false},
		{"url credentials", App{Kind: AppURL, URL: "https://u:p@example.com/"}, false},
		{"bundle ok", App{Kind: AppBundle, URL: "https://example.com/b.zip", SHA256: hash, Size: 10, Version: "1"}, true},
		{"bundle http", App{Kind: AppBundle, URL: "http://example.com/b.zip", SHA256: hash, Size: 10}, false},
		{"bundle short hash", App{Kind: AppBundle, URL: "https://example.com/b.zip", SHA256: hash[:62], Size: 10}, false},
		{"bundle non-hex hash", App{Kind: AppBundle, URL: "https://example.com/b.zip", SHA256: strings.Repeat("zz", 32), Size: 10}, false},
		{"bundle upper hash", App{Kind: AppBundle, URL: "https://example.com/b.zip", SHA256: strings.ToUpper(hash), Size: 10}, false},
		{"bundle size 0", App{Kind: AppBundle, URL: "https://example.com/b.zip", SHA256: hash}, false},
		{"bundle size negative", App{Kind: AppBundle, URL: "https://example.com/b.zip", SHA256: hash, Size: -1}, false},
		{"bundle no url", App{Kind: AppBundle, SHA256: hash, Size: 10}, false},
		{"unknown kind", App{Kind: "native"}, false},
		{"empty kind", App{}, false},
	}
	for _, c := range cases {
		if err := c.a.Validate(); (err == nil) != c.ok {
			t.Errorf("%s: err %v", c.name, err)
		}
	}
}

func TestConfigAndReleaseValidate(t *testing.T) {
	t.Parallel()
	v := loadVectors(t)
	srv := EncodePublicKey(v.key(t, "server").Public().(ed25519.PublicKey))
	good := Config{DeviceID: "dev_01", Seq: 1, App: App{Kind: AppNone}, ServerKeys: []string{srv}}
	if err := good.Validate(); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	mut := func(f func(c *Config)) Config { c := good; f(&c); return c }
	for name, c := range map[string]Config{
		"no device id":   mut(func(c *Config) { c.DeviceID = "" }),
		"seq zero":       mut(func(c *Config) { c.Seq = 0 }),
		"bad app":        mut(func(c *Config) { c.App = App{Kind: "x"} }),
		"bad settings":   mut(func(c *Config) { c.Settings.HeartbeatS = 5 }),
		"bad server key": mut(func(c *Config) { c.ServerKeys = []string{"nope"} }),
		"too many keys":  mut(func(c *Config) { c.ServerKeys = make([]string, MaxServerKeys+1) }),
	} {
		if c.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}

	rel := Release{Version: "0.1.1", Platform: "linux-amd64", URL: "https://example.com/a", SHA256: strings.Repeat("0", 64), Size: 1}
	if err := rel.Validate(); err != nil {
		t.Fatalf("release: %v", err)
	}
	for name, r := range map[string]Release{
		"no version":  {Platform: rel.Platform, URL: rel.URL, SHA256: rel.SHA256, Size: 1},
		"http":        {Version: "1", Platform: rel.Platform, URL: "http://example.com/a", SHA256: rel.SHA256, Size: 1},
		"bad hash":    {Version: "1", Platform: rel.Platform, URL: rel.URL, SHA256: "x", Size: 1},
		"no size":     {Version: "1", Platform: rel.Platform, URL: rel.URL, SHA256: rel.SHA256},
		"no platform": {Version: "1", URL: rel.URL, SHA256: rel.SHA256, Size: 1},
	} {
		if r.Validate() == nil {
			t.Errorf("release %s accepted", name)
		}
	}
}
