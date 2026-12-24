package actionpolicy

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Environment variables.
const (
	// EnvMode is off, monitor or enforce. Unset means enforce when EnvFile is
	// set and off otherwise.
	EnvMode = "ARTEX_ACTION_POLICY"
	// EnvFile is the path of the policy file. Mount it read-only, outside any
	// directory an agent can write.
	EnvFile = "ARTEX_ACTION_POLICY_FILE"
)

// Mode says what a refusal does.
type Mode string

const (
	ModeOff     Mode = "off"
	ModeMonitor Mode = "monitor" // log what would be refused, refuse nothing
	ModeEnforce Mode = "enforce"
)

// reloadEvery bounds how often the file is checked for changes.
const reloadEvery = time.Second

// Enforcer holds the current policy and reloads it when the file changes.
// While the file cannot be read or is invalid, enforce mode refuses every
// request: a policy the operator broke must not turn into no policy.
type Enforcer struct {
	mode Mode
	file string
	now  func() time.Time

	mu        sync.Mutex
	cur       *Policy
	loadErr   error
	modTime   time.Time
	size      int64
	lastCheck time.Time

	allowed, refused atomic.Int64
}

// ParseMode validates a mode string.
func ParseMode(s string) (Mode, error) {
	switch m := Mode(strings.ToLower(strings.TrimSpace(s))); m {
	case ModeOff, ModeMonitor, ModeEnforce:
		return m, nil
	default:
		return "", fmt.Errorf("%s=%q: want off, monitor or enforce", EnvMode, s)
	}
}

// FromEnv builds the enforcer the environment asks for. It returns nil, nil
// when the policy is off. In monitor and enforce mode the file must load at
// start: a broken policy stops the server rather than starting it unguarded.
func FromEnv() (*Enforcer, error) {
	file := strings.TrimSpace(os.Getenv(EnvFile))
	raw := strings.TrimSpace(os.Getenv(EnvMode))
	mode := ModeOff
	if raw == "" && file != "" {
		mode = ModeEnforce
	} else if raw != "" {
		m, err := ParseMode(raw)
		if err != nil {
			return nil, err
		}
		mode = m
	}
	if mode == ModeOff {
		return nil, nil
	}
	if file == "" {
		return nil, fmt.Errorf("%s=%s needs %s", EnvMode, mode, EnvFile)
	}
	return New(mode, file)
}

// New loads file and returns an enforcer in mode.
func New(mode Mode, file string) (*Enforcer, error) {
	e := &Enforcer{mode: mode, file: file, now: time.Now}
	e.mu.Lock()
	e.reloadLocked(true)
	err := e.loadErr
	e.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return e, nil
}

// NewStatic returns an enforcer over an already parsed policy (tests, tools).
func NewStatic(mode Mode, p *Policy) *Enforcer {
	return &Enforcer{mode: mode, cur: p, now: time.Now}
}

// Mode reports the enforcer's mode. A nil enforcer is off.
func (e *Enforcer) Mode() Mode {
	if e == nil {
		return ModeOff
	}
	return e.mode
}

// Enforcing reports whether refusals take effect.
func (e *Enforcer) Enforcing() bool { return e.Mode() == ModeEnforce }

func (e *Enforcer) reloadLocked(force bool) {
	if e.file == "" {
		return
	}
	now := e.now()
	if !force && now.Sub(e.lastCheck) < reloadEvery {
		return
	}
	e.lastCheck = now
	st, err := os.Stat(e.file)
	if err != nil {
		e.fail(fmt.Errorf("action policy: %w", err))
		return
	}
	if !force && e.loadErr == nil && st.ModTime().Equal(e.modTime) && st.Size() == e.size {
		return
	}
	p, err := Load(e.file)
	if err != nil {
		e.fail(err)
		return
	}
	if e.loadErr != nil || e.cur != nil {
		slog.Info("[action-policy] reloaded", "file", e.file, "protected", len(p.Protected), "read_only", len(p.ReadOnly), "grants", len(p.Grants))
	}
	e.cur, e.loadErr, e.modTime, e.size = p, nil, st.ModTime(), st.Size()
}

func (e *Enforcer) fail(err error) {
	if e.loadErr == nil || e.loadErr.Error() != err.Error() {
		slog.Error("[action-policy] policy unusable; refusing every request until it is fixed", "file", e.file, "err", err)
	}
	e.cur, e.loadErr = nil, err
}

// Policy returns the current policy, or the reason there is none.
func (e *Enforcer) Policy() (*Policy, error) {
	if e == nil {
		return nil, errors.New("action policy off")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.reloadLocked(false)
	if e.cur == nil {
		if e.loadErr != nil {
			return nil, e.loadErr
		}
		return nil, errors.New("action policy not loaded")
	}
	return e.cur, nil
}

// Decide decides r. A nil or off enforcer allows everything.
func (e *Enforcer) Decide(r Request) Decision {
	if e == nil || e.mode == ModeOff {
		return Decision{Allow: true, Reason: "action policy off"}
	}
	p, err := e.Policy()
	var d Decision
	if err != nil {
		d = Decision{Class: Destructive, Reason: "action policy unusable: " + err.Error()}
	} else {
		d = p.Decide(r, e.now())
	}
	if !d.Allow {
		e.refused.Add(1)
		slog.Warn("[action-policy] refused", "mode", e.mode, "task", r.TaskID, "host", r.Host, "method", r.Method,
			"path", logPath(r), "class", d.Class.String(), "reason", d.Reason)
		if e.mode == ModeMonitor {
			d.Allow, d.Monitor = true, true
		}
	} else {
		e.allowed.Add(1)
		if d.GrantID != "" {
			slog.Info("[action-policy] granted", "task", r.TaskID, "host", r.Host, "method", r.Method,
				"path", logPath(r), "grant", d.GrantID)
		}
	}
	return d
}

// Counts returns how many requests were allowed and refused (monitor-mode
// would-refusals included) since start.
func (e *Enforcer) Counts() (allowed, refused int64) {
	if e == nil {
		return 0, 0
	}
	return e.allowed.Load(), e.refused.Load()
}

func logPath(r Request) string {
	if r.URL == nil {
		return ""
	}
	p := r.URL.EscapedPath()
	if len(p) > 200 {
		p = p[:200] + "..."
	}
	return p
}

var defaultEnforcer atomic.Pointer[Enforcer]

// SetDefault installs the process-wide enforcer (the server does this once at
// start). Default returns it, or nil when the policy is off.
func SetDefault(e *Enforcer) { defaultEnforcer.Store(e) }

// Default returns the process-wide enforcer.
func Default() *Enforcer { return defaultEnforcer.Load() }
