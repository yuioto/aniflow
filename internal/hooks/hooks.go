package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/yuioto/aniflow/internal/config"
)

// CooldownChecker persists deduplication timestamps for noisy notifications.
type CooldownChecker interface {
	CheckAndTouchCooldown(ctx context.Context, dedupKey string, cooldown time.Duration, now time.Time) (bool, error)
}

// Event is the structured JSON payload sent to webhooks and exec scripts.
type Event struct {
	Type     string         `json:"type"`
	Target   string         `json:"target,omitempty"` // optional specific hook name
	Time     time.Time      `json:"time"`
	Level    string         `json:"level,omitempty"`
	DedupKey string         `json:"dedup_key,omitempty"`
	Message  string         `json:"message,omitempty"`
	Data     map[string]any `json:"data,omitempty"`
	Cooldown time.Duration  `json:"-"`
}

// Dispatcher asynchronously dispatches events to configured webhooks and scripts
// without ever blocking the BitTorrent engine or RSS poller.
type Dispatcher struct {
	hooks    []config.HookConfig
	client   *http.Client
	cooldown CooldownChecker
	queue    chan Event
	wg       sync.WaitGroup
}

func New(hooks []config.HookConfig, httpProxy string, cooldown CooldownChecker) (*Dispatcher, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if strings.TrimSpace(httpProxy) != "" {
		u, err := url.Parse(httpProxy)
		if err != nil {
			return nil, fmt.Errorf("hooks: invalid http_proxy: %w", err)
		}
		transport.Proxy = http.ProxyURL(u)
	}
	return &Dispatcher{
		hooks:    append([]config.HookConfig(nil), hooks...),
		client:   &http.Client{Transport: transport},
		cooldown: cooldown,
		queue:    make(chan Event, 128),
	}, nil
}

// Start launches the background dispatch worker until ctx is cancelled.
func (d *Dispatcher) Start(ctx context.Context) {
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case ev := <-d.queue:
				d.handle(ctx, ev)
			}
		}
	}()
}

// Wait waits for the background worker to finish after ctx cancellation.
func (d *Dispatcher) Wait() { d.wg.Wait() }

// Emit enqueues an event asynchronously; drops with warning if queue is full.
func (d *Dispatcher) Emit(ev Event) {
	if len(d.hooks) == 0 {
		return
	}
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	select {
	case d.queue <- ev:
	default:
		slog.Warn("hook queue full, dropping event", "type", ev.Type, "key", ev.DedupKey)
	}
}

func (d *Dispatcher) handle(ctx context.Context, ev Event) {
	if ev.Cooldown > 0 && ev.DedupKey != "" && d.cooldown != nil {
		ok, err := d.cooldown.CheckAndTouchCooldown(ctx, ev.DedupKey, ev.Cooldown, ev.Time)
		if err != nil {
			slog.Error("hook cooldown check failed", "key", ev.DedupKey, "error", err)
		} else if !ok {
			slog.Debug("hook suppressed by cooldown", "type", ev.Type, "key", ev.DedupKey)
			return
		}
	}

	payload, err := json.Marshal(ev)
	if err != nil {
		slog.Error("marshal hook event", "error", err)
		return
	}

	for _, h := range d.hooks {
		if !matchesHook(h, ev) {
			continue
		}
		timeout := h.Timeout.Duration
		if timeout <= 0 {
			timeout = 15 * time.Second
		}
		hCtx, cancel := context.WithTimeout(ctx, timeout)
		var callErr error
		switch h.Type {
		case "webhook":
			callErr = d.sendWebhook(hCtx, h, payload)
		case "exec":
			callErr = d.runExec(hCtx, h, payload)
		}
		cancel()
		if callErr != nil {
			slog.Error("hook delivery failed", "hook", h.Name, "type", h.Type, "event", ev.Type, "error", callErr)
		} else {
			slog.Info("hook delivered", "hook", h.Name, "event", ev.Type)
		}
	}
}

func matchesHook(h config.HookConfig, ev Event) bool {
	if ev.Target != "" {
		return h.Name == ev.Target
	}
	if len(h.Events) == 0 {
		return true
	}
	return slices.Contains(h.Events, ev.Type) || slices.Contains(h.Events, "*")
}

func (d *Dispatcher) sendWebhook(ctx context.Context, h config.HookConfig, payload []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "aniflow/0.1")
	for k, v := range h.Headers {
		req.Header.Set(k, v)
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("http status %d", resp.StatusCode)
	}
	return nil
}

func (d *Dispatcher) runExec(ctx context.Context, h config.HookConfig, payload []byte) error {
	cmd := exec.CommandContext(ctx, h.Command[0], h.Command[1:]...)
	cmd.Stdin = bytes.NewReader(payload)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w (stderr: %s)", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}
