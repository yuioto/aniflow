package hooks_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuioto/aniflow/internal/config"
	"github.com/yuioto/aniflow/internal/hooks"
)

type memCooldown struct {
	last map[string]time.Time
}

func (m *memCooldown) CheckAndTouchCooldown(_ context.Context, key string, cd time.Duration, now time.Time) (bool, error) {
	if prev, ok := m.last[key]; ok && now.Sub(prev) < cd {
		return false, nil
	}
	m.last[key] = now
	return true, nil
}

func TestWebhookDeliveryAndCooldown(t *testing.T) {
	var hits atomic.Int32
	var lastMsg atomic.Value

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev hooks.Event
		if err := json.NewDecoder(r.Body).Decode(&ev); err == nil {
			lastMsg.Store(ev.Message)
		}
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cd := &memCooldown{last: make(map[string]time.Time)}
	d, err := hooks.New([]config.HookConfig{{
		Name:    "test-wh",
		Type:    "webhook",
		URL:     srv.URL,
		Events:  []string{"notify"},
		Timeout: config.Duration{Duration: 5 * time.Second},
	}}, "", cd)
	if err != nil {
		t.Fatalf("hooks.New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	d.Start(ctx)

	now := time.Now()
	d.Emit(hooks.Event{Type: "notify", DedupKey: "disk-low", Cooldown: time.Hour, Message: "first", Time: now})
	d.Emit(hooks.Event{Type: "notify", DedupKey: "disk-low", Cooldown: time.Hour, Message: "suppressed", Time: now.Add(time.Minute)})
	d.Emit(hooks.Event{Type: "notify", DedupKey: "disk-low", Cooldown: time.Hour, Message: "after-cd", Time: now.Add(2 * time.Hour)})

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && hits.Load() < 2 {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	d.Wait()

	if got := hits.Load(); got != 2 {
		t.Fatalf("expected 2 webhook deliveries (1 suppressed by cooldown), got %d", got)
	}
	if got, _ := lastMsg.Load().(string); got != "after-cd" {
		t.Fatalf("last message = %q, want %q", got, "after-cd")
	}
}
