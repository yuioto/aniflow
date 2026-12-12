package daemon

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/yuioto/aniflow/internal/model"
	"github.com/yuioto/aniflow/internal/policy"
	"github.com/yuioto/aniflow/pkg/guard"
)

type StatusResponse struct {
	System   model.SystemView    `json:"system"`
	Torrents []model.TorrentView `json:"torrents"`
	Bans     []guard.BanRecord   `json:"bans"`
}

func (d *Daemon) startAPIServer() (*http.Server, error) {
	if err := os.MkdirAll(filepath.Dir(d.cfg.SocketPath), 0o755); err != nil {
		return nil, err
	}
	_ = os.Remove(d.cfg.SocketPath)

	ln, err := net.Listen("unix", d.cfg.SocketPath)
	if err != nil {
		return nil, fmt.Errorf("listen unix socket %s: %w", d.cfg.SocketPath, err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", d.handleStatus)
	mux.HandleFunc("GET /api/inspect", d.handleInspect)
	mux.HandleFunc("POST /api/plan/manage", d.handlePlanManage)
	mux.HandleFunc("PATCH /api/torrents/{hash}/facts", d.handlePatchFacts)

	srv := &http.Server{Handler: mux}
	go func() {
		_ = srv.Serve(ln)
	}()
	return srv, nil
}

func (d *Daemon) handleStatus(w http.ResponseWriter, _ *http.Request) {
	now := time.Now()
	torrents := d.btEng.Snapshot(now)
	var bans []guard.BanRecord
	if d.guardEng != nil {
		bans = d.guardEng.ActiveBans()
	}
	writeJSON(w, http.StatusOK, StatusResponse{
		System:   d.buildSystemView(now, torrents),
		Torrents: torrents,
		Bans:     bans,
	})
}

func (d *Daemon) handleInspect(w http.ResponseWriter, r *http.Request) {
	prefix := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("hash")))
	torrents := d.btEng.Snapshot(time.Now())
	if prefix == "" {
		writeJSON(w, http.StatusOK, torrents)
		return
	}
	for _, t := range torrents {
		if strings.HasPrefix(t.InfoHash, prefix) {
			writeJSON(w, http.StatusOK, t)
			return
		}
	}
	http.Error(w, "torrent not found", http.StatusNotFound)
}

func (d *Daemon) handlePlanManage(w http.ResponseWriter, _ *http.Request) {
	d.policyMu.RLock()
	prog := d.manageProg
	d.policyMu.RUnlock()
	if prog == nil {
		writeJSON(w, http.StatusOK, []model.Action{})
		return
	}
	now := time.Now()
	torrents := d.btEng.Snapshot(now)
	acts, err := prog.Eval(policy.ManageEnv{
		Torrents: torrents,
		Sys:      d.buildSystemView(now, torrents),
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, resolveActionConflicts(acts))
}

func (d *Daemon) handlePatchFacts(w http.ResponseWriter, r *http.Request) {
	hash := strings.ToLower(r.PathValue("hash"))
	var patch map[string]any
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := d.store.MergeTorrentFacts(r.Context(), hash, patch); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	d.btEng.UpdateFacts(hash, patch)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
