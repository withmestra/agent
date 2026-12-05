// SPDX-License-Identifier: Apache-2.0

// Package protocol is the wire protocol between a Mestra Agent and a server: the message types, request signing,
// signed envelopes and the validation both sides apply. PROTOCOL.md at the repository root is the specification;
// this package is its reference implementation.
//
// Every JSON field is snake_case, unknown fields are ignored on read, and every binary value (keys, signatures,
// envelope payloads) is base64url without padding.
package protocol

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"withmestra.com/panels"
	"withmestra.com/panels/profile"
)

// BasePath is the path every route hangs from.
const BasePath = "/agent/v1"

// Limits the spec fixes.
const (
	MaxScreenshotBytes = 10 << 20 // PUT /screenshots/{command_id}
	MaxLogBytes        = 5 << 20  // PUT /logs/{command_id}
	MaxEnvelopePayload = 1 << 20  // decoded envelope payload
	MaxServerKeys      = 8        // server keys a config may pin
	MaxOnOff           = 32       // on/off windows in settings

	MinHeartbeatS     = 15
	MaxHeartbeatS     = 600
	DefaultHeartbeatS = 60
)

// App kinds.
const (
	AppNone   = "none"
	AppURL    = "url"
	AppBundle = "bundle"
)

// Command actions.
const (
	ActionReboot       = "reboot"
	ActionRestartApp   = "restart_app"
	ActionRefetch      = "refetch"
	ActionScreenshot   = "screenshot"
	ActionLogs         = "logs"
	ActionVolume       = "volume"
	ActionDisplayPower = "display_power"
	ActionPanel        = "panel"
)

// PairRequest is the body of POST /pair. PublicKey is the device's Ed25519 public key.
type PairRequest struct {
	PublicKey    string `json:"public_key"`
	Platform     string `json:"platform"`
	AgentVersion string `json:"agent_version"`
	Hostname     string `json:"hostname"`
}

// PairStarted is the 201 reply to POST /pair. Code is shown on the screen; PollAfterS is how long to wait
// before the first GET /pair/{pair_id}.
type PairStarted struct {
	PairID     string `json:"pair_id"`
	Code       string `json:"code"`
	PollAfterS int    `json:"poll_after_s"`
}

// PairResult is the 200 reply to GET /pair/{pair_id} once the code is claimed. ServerKeys are the
// server's public keys, which become the pinned set for config envelopes.
type PairResult struct {
	DeviceID   string   `json:"device_id"`
	ServerKeys []string `json:"server_keys"`
}

// Config is the payload of the config envelope. ServerKeys, when present, replaces the pinned set.
type Config struct {
	DeviceID   string   `json:"device_id"`
	Seq        int64    `json:"seq"`
	App        App      `json:"app"`
	Settings   Settings `json:"settings"`
	ServerKeys []string `json:"server_keys,omitempty"`
}

// App says what the device runs: nothing, a hosted URL, or a zip bundle served locally. The bundle's hash and
// size are pinned here, so the config envelope's signature covers the download.
type App struct {
	Kind    string `json:"kind"`
	URL     string `json:"url,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
	Size    int64  `json:"size,omitempty"`
	Version string `json:"version,omitempty"`
}

// OnOff is one daily on/off window. Days is a comma list of mon..sun, empty for every day. On and Off are
// 24-hour "HH:MM" local times; an Off earlier than On means the window ends the next day.
type OnOff struct {
	Days string `json:"days,omitempty"`
	On   string `json:"on"`
	Off  string `json:"off"`
}

// Settings are the operator's device settings. A zero HeartbeatS means the default (60 s); a nil Volume leaves
// the volume alone; an empty Timezone leaves the system's.
type Settings struct {
	HeartbeatS int            `json:"heartbeat_s,omitempty"`
	Volume     *int           `json:"volume"`
	Timezone   string         `json:"timezone,omitempty"`
	OnOff      []OnOff        `json:"on_off,omitempty"`
	Panel      *PanelSettings `json:"panel,omitempty"`
}

// Heartbeat returns the heartbeat interval in seconds with the default applied.
func (s Settings) Heartbeat() int {
	if s.HeartbeatS == 0 {
		return DefaultHeartbeatS
	}
	return s.HeartbeatS
}

// PanelSettings says how to reach the display panel, in the terms of the Mestra Panels module. Exactly one of
// ProfileID (a built-in profile) or Profile (a profile document, inline) is set. Port is the serial port
// name: "COM3" on Windows; on Linux and macOS /dev/ttyS*, /dev/ttyUSB*, /dev/ttyACM*, /dev/ttyAMA* (such as "/dev/ttyUSB0") or /dev/serial/by-id/*. Host is a private "ip:port".
// ExtraPorts approves LAN control ports beyond the documented panel ones.
type PanelSettings struct {
	ProfileID  string          `json:"profile_id,omitempty"`
	Profile    json.RawMessage `json:"profile,omitempty"`
	Transport  string          `json:"transport"`
	Port       string          `json:"port,omitempty"`
	Baud       int             `json:"baud,omitempty"`
	Host       string          `json:"host,omitempty"`
	SetID      int             `json:"set_id"`
	ExtraPorts []int           `json:"extra_ports,omitempty"`
}

// Heartbeat is the body of POST /heartbeat.
type Heartbeat struct {
	Status Status `json:"status"`
}

// Status is what the device reports about itself. BootTime is unix seconds.
type Status struct {
	AgentVersion string       `json:"agent_version"`
	App          AppStatus    `json:"app"`
	BootTime     int64        `json:"boot_time"`
	DiskFreeMB   int64        `json:"disk_free_mb"`
	Panel        *PanelStatus `json:"panel,omitempty"`
	Update       UpdateStatus `json:"update"`
	LastError    string       `json:"last_error,omitempty"`
}

// AppStatus is the hosted app's state.
type AppStatus struct {
	Kind       string `json:"kind"`
	Version    string `json:"version,omitempty"`
	Running    bool   `json:"running"`
	Restarts1h int    `json:"restarts_1h"`
}

// PanelStatus is the display panel's last known state; OK is false when it could not be reached.
type PanelStatus struct {
	Power string `json:"power,omitempty"`
	Input string `json:"input,omitempty"`
	OK    bool   `json:"ok"`
}

// UpdateStatus is the self-update state ("off", "idle", "downloading", "installing", "pending", "failed") and the version
// it concerns, if any.
type UpdateStatus struct {
	State   string `json:"state"`
	Version string `json:"version,omitempty"`
}

// HeartbeatReply is the payload of the envelope the server answers POST /heartbeat with (see SealCommands). It
// names the device and the ts of the heartbeat request it answers, so it cannot be replayed to another device or
// as the answer to another heartbeat. The agent refetches the config when ConfigETag differs from the ETag of the
// one it holds.
type HeartbeatReply struct {
	DeviceID   string    `json:"device_id"`
	TS         int64     `json:"ts"`
	ConfigETag string    `json:"config_etag"`
	Commands   []Command `json:"commands"`
}

// Command is one instruction for the device. Args is the action's argument object, if it has any.
type Command struct {
	ID     string          `json:"id"`
	Action string          `json:"action"`
	Args   json.RawMessage `json:"args,omitempty"`
}

// VolumeArgs are the arguments of the volume action.
type VolumeArgs struct {
	Level int `json:"level"`
}

// DisplayPowerArgs are the arguments of the display_power action.
type DisplayPowerArgs struct {
	On bool `json:"on"`
}

// PanelArgs are the arguments of the panel action: a Mestra Panels command name and its value, if it takes one.
type PanelArgs struct {
	Command string `json:"command"`
	Value   *int   `json:"value,omitempty"`
}

// CommandResult is the body of POST /commands/{id}/result.
type CommandResult struct {
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Release is the payload of a release envelope: the agent build to install.
type Release struct {
	Version  string `json:"version"`
	Platform string `json:"platform"`
	URL      string `json:"url"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
}

var (
	sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hhmmPattern   = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	zonePattern   = regexp.MustCompile(`^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+){0,2}$`)
	serialPath    = regexp.MustCompile(`^/dev/(tty(S|USB|ACM|AMA)[0-9]{1,3}|serial/by-id/[A-Za-z0-9._:+-]{1,128})$`)
	comPattern    = regexp.MustCompile(`^COM([1-9][0-9]{0,2})$`)
	weekdays      = []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}
)

func validHTTPURL(s string, httpsOnly bool) error {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("not a URL with a host")
	}
	if u.Scheme != "https" && (httpsOnly || u.Scheme != "http") {
		if httpsOnly {
			return fmt.Errorf("must be https")
		}
		return fmt.Errorf("must be http or https")
	}
	if u.User != nil {
		return fmt.Errorf("must not carry credentials")
	}
	return nil
}

// Validate checks an App: a url app needs an http(s) URL; a bundle needs an https URL, a lowercase 64-hex
// sha256 and a size above zero; none takes nothing.
func (a App) Validate() error {
	switch a.Kind {
	case AppNone:
		return nil
	case AppURL:
		if err := validHTTPURL(a.URL, false); err != nil {
			return fmt.Errorf("app url: %w", err)
		}
	case AppBundle:
		if err := validHTTPURL(a.URL, true); err != nil {
			return fmt.Errorf("app url: %w", err)
		}
		if !sha256Pattern.MatchString(a.SHA256) {
			return fmt.Errorf("app sha256: must be 64 lowercase hex digits")
		}
		if a.Size <= 0 {
			return fmt.Errorf("app size: must be above zero")
		}
		if len(a.Version) > 64 {
			return fmt.Errorf("app version: longer than 64 bytes")
		}
	default:
		return fmt.Errorf("app kind: %q is not none, url or bundle", a.Kind)
	}
	return nil
}

// Validate checks an on/off window.
func (o OnOff) Validate() error {
	if !hhmmPattern.MatchString(o.On) || !hhmmPattern.MatchString(o.Off) {
		return fmt.Errorf("on_off: on and off must be HH:MM, 00:00 to 23:59")
	}
	if o.On == o.Off {
		return fmt.Errorf("on_off: on and off are the same time")
	}
	if o.Days == "" {
		return nil
	}
	seen := map[string]bool{}
	for _, d := range strings.Split(o.Days, ",") {
		if !contains(weekdays, d) {
			return fmt.Errorf("on_off: day %q is not mon..sun", d)
		}
		if seen[d] {
			return fmt.Errorf("on_off: day %q repeated", d)
		}
		seen[d] = true
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Validate checks the settings a server sends and an agent acts on.
func (s Settings) Validate() error {
	if s.HeartbeatS != 0 && (s.HeartbeatS < MinHeartbeatS || s.HeartbeatS > MaxHeartbeatS) {
		return fmt.Errorf("heartbeat_s: %d is outside %d..%d", s.HeartbeatS, MinHeartbeatS, MaxHeartbeatS)
	}
	if s.Volume != nil && (*s.Volume < 0 || *s.Volume > 100) {
		return fmt.Errorf("volume: %d is outside 0..100", *s.Volume)
	}
	if s.Timezone == "Local" {
		return fmt.Errorf(`timezone: "Local" is not an IANA zone name; use a name such as Europe/Paris or UTC`)
	}
	if s.Timezone != "" && (len(s.Timezone) > 64 || !zonePattern.MatchString(s.Timezone)) {
		return fmt.Errorf("timezone: %q is not a zone name such as Europe/Paris", s.Timezone)
	}
	if len(s.OnOff) > MaxOnOff {
		return fmt.Errorf("on_off: more than %d windows", MaxOnOff)
	}
	for _, o := range s.OnOff {
		if err := o.Validate(); err != nil {
			return err
		}
	}
	if s.Panel != nil {
		if err := s.Panel.Validate(); err != nil {
			return fmt.Errorf("panel: %w", err)
		}
	}
	return nil
}

// ResolveProfile returns the panel profile the settings name: the built-in ProfileID, or the inline Profile
// parsed and validated by the Panels module. Exactly one must be set.
func (p PanelSettings) ResolveProfile() (profile.Profile, error) {
	switch {
	case p.ProfileID != "" && len(p.Profile) > 0:
		return profile.Profile{}, fmt.Errorf("set profile_id or profile, not both")
	case p.ProfileID != "":
		prof, ok := profile.Builtin(p.ProfileID)
		if !ok {
			return profile.Profile{}, fmt.Errorf("profile_id: %q is not a built-in profile", p.ProfileID)
		}
		return prof, nil
	case len(p.Profile) > 0:
		prof, err := profile.Parse(p.Profile)
		if err != nil {
			return profile.Profile{}, fmt.Errorf("profile: %w", err)
		}
		return prof, nil
	}
	return profile.Profile{}, fmt.Errorf("set profile_id or profile")
}

// Validate applies the Panels module's own rules to the settings: the profile, the set ID range, the
// transport, the serial port and speed or the LAN host and control port, and the approved extra ports.
func (p PanelSettings) Validate() error {
	prof, err := p.ResolveProfile()
	if err != nil {
		return err
	}
	if prof.NoControl() {
		return fmt.Errorf("profile: the profile has no panel control")
	}
	if err := profile.ValidExtraPorts(p.ExtraPorts); err != nil {
		return err
	}
	if p.SetID < prof.SetID.Min || p.SetID > prof.SetID.Max {
		return fmt.Errorf("set_id: %d is outside the profile's range %d..%d", p.SetID, prof.SetID.Min, prof.SetID.Max)
	}
	switch p.Transport {
	case "serial":
		if prof.Transport.Serial == nil {
			return fmt.Errorf("transport: the profile has no serial transport")
		}
		if p.Host != "" {
			return fmt.Errorf("host: not allowed on a serial transport")
		}
		if !validSerialPort(p.Port) {
			return fmt.Errorf("port: %q is not COM1..COM256, /dev/ttyS|USB|ACM|AMA<n> or /dev/serial/by-id/*", p.Port)
		}
		if !containsInt(prof.Transport.Serial.Bauds, p.Baud) {
			return fmt.Errorf("baud: %d is not one of the profile's speeds", p.Baud)
		}
	case "lan":
		if prof.Transport.LAN == nil {
			return fmt.Errorf("transport: the profile has no lan transport")
		}
		if p.Port != "" || p.Baud != 0 {
			return fmt.Errorf("port and baud: not allowed on a lan transport")
		}
		if err := panels.ValidHost(p.Host); err != nil {
			return fmt.Errorf("host: %w", err)
		}
		if ap, _ := netip.ParseAddrPort(p.Host); int(ap.Port()) != prof.Transport.LAN.Port {
			return fmt.Errorf("host: port must be the profile's control port %d", prof.Transport.LAN.Port)
		}
		if !profile.PortAllowed(prof.Transport.LAN.Port, p.ExtraPorts) {
			return fmt.Errorf("host: %d is not a known panel control port", prof.Transport.LAN.Port)
		}
	default:
		return fmt.Errorf("transport: %q is not serial or lan", p.Transport)
	}
	return nil
}

func validSerialPort(s string) bool {
	if m := comPattern.FindStringSubmatch(s); m != nil {
		n := 0
		fmt.Sscanf(m[1], "%d", &n)
		return n >= 1 && n <= 256
	}
	if !serialPath.MatchString(s) {
		return false
	}
	// A by-id name made only of dots is the directory itself or its parent.
	return strings.Trim(s[strings.LastIndex(s, "/")+1:], ".") != ""
}

func containsInt(list []int, n int) bool {
	for _, x := range list {
		if x == n {
			return true
		}
	}
	return false
}

// Validate checks a config as an agent receives it, before acting on any of it.
func (c Config) Validate() error {
	if !ValidID(c.DeviceID) {
		return fmt.Errorf("device_id: not a valid id")
	}
	if c.Seq < 1 || c.Seq > MaxSeq {
		return fmt.Errorf("seq: must be 1 to %d", int64(MaxSeq))
	}
	if err := c.App.Validate(); err != nil {
		return err
	}
	if err := c.Settings.Validate(); err != nil {
		return err
	}
	if c.ServerKeys != nil {
		return validateServerKeys(c.ServerKeys)
	}
	return nil
}

// validateServerKeys checks a pinned-set replacement: 1 to MaxServerKeys distinct well-formed public keys.
func validateServerKeys(keys []string) error {
	if len(keys) == 0 || len(keys) > MaxServerKeys {
		return fmt.Errorf("server_keys: %d keys, want 1 to %d", len(keys), MaxServerKeys)
	}
	seen := map[string]bool{}
	for _, k := range keys {
		if _, err := ParsePublicKey(k); err != nil {
			return fmt.Errorf("server_keys: %w", err)
		}
		if seen[k] {
			return fmt.Errorf("server_keys: a key is repeated")
		}
		seen[k] = true
	}
	return nil
}

// MaxSeq is the largest config seq: 2^53-1, so every JSON implementation reads it exactly.
const MaxSeq = 1<<53 - 1

// Poll interval bounds and the most commands one heartbeat reply may carry.
const (
	MinPollAfterS  = 1
	MaxPollAfterS  = 60
	MaxCommands    = 32
	MaxActionLen   = 32
	MaxPairCodeLen = 32
)

// Validate checks a pairing start reply.
func (p PairStarted) Validate() error {
	if !ValidID(p.PairID) {
		return fmt.Errorf("pair_id: not a valid id")
	}
	if p.Code == "" || len(p.Code) > MaxPairCodeLen {
		return fmt.Errorf("code: empty or longer than %d bytes", MaxPairCodeLen)
	}
	if p.PollAfterS < MinPollAfterS || p.PollAfterS > MaxPollAfterS {
		return fmt.Errorf("poll_after_s: %d is outside %d..%d", p.PollAfterS, MinPollAfterS, MaxPollAfterS)
	}
	return nil
}

// Validate checks a claimed pairing's reply.
func (p PairResult) Validate() error {
	if !ValidID(p.DeviceID) {
		return fmt.Errorf("device_id: not a valid id")
	}
	return validateServerKeys(p.ServerKeys)
}

// Validate checks a command's envelope: its id and action name. It does not check the action is one the device
// knows (an unknown action is answered as unsupported) or its args.
func (c Command) Validate() error {
	if !ValidID(c.ID) {
		return fmt.Errorf("command id: not a valid id")
	}
	if c.Action == "" || len(c.Action) > MaxActionLen {
		return fmt.Errorf("command action: empty or longer than %d bytes", MaxActionLen)
	}
	return nil
}

// Validate checks a heartbeat reply: at most MaxCommands commands, each valid.
func (h HeartbeatReply) Validate() error {
	if len(h.Commands) > MaxCommands {
		return fmt.Errorf("commands: %d, at most %d", len(h.Commands), MaxCommands)
	}
	for _, c := range h.Commands {
		if err := c.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// Validate checks a release payload before the agent downloads anything.
func (r Release) Validate() error {
	if _, err := CompareVersions(r.Version, r.Version); err != nil || len(r.Version) > 64 {
		return fmt.Errorf("version: %q is not a semver 2.0 version of at most 64 bytes", r.Version)
	}
	if r.Platform == "" {
		return fmt.Errorf("platform: empty")
	}
	if err := validHTTPURL(r.URL, true); err != nil {
		return fmt.Errorf("url: %w", err)
	}
	if !sha256Pattern.MatchString(r.SHA256) {
		return fmt.Errorf("sha256: must be 64 lowercase hex digits")
	}
	if r.Size <= 0 {
		return fmt.Errorf("size: must be above zero")
	}
	return nil
}
