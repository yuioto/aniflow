package webdav_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yuioto/aniflow/internal/webdav"
)

func TestReadOnlyWebDAV(t *testing.T) {
	root := t.TempDir()
	animeDir := filepath.Join(root, "Frieren")
	if err := os.MkdirAll(animeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	epPath := filepath.Join(animeDir, "ep01.mkv")
	if err := os.WriteFile(epPath, []byte("0123456789abcdef"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".secret"), []byte("hidden"), 0o600); err != nil {
		t.Fatal(err)
	}

	h := webdav.NewHandler(root, "")

	// 1. PROPFIND lists directory without exposing dotfiles.
	req := httptest.NewRequest("PROPFIND", "/", nil)
	req.Header.Set("Depth", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMultiStatus {
		t.Fatalf("PROPFIND / status = %d, want 207", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Frieren") {
		t.Fatalf("PROPFIND body missing Frieren: %s", body)
	}
	if strings.Contains(body, ".secret") {
		t.Fatalf("PROPFIND body must hide dotfiles: %s", body)
	}

	// 2. GET on file supports HTTP Range seeking.
	req = httptest.NewRequest(http.MethodGet, "/Frieren/ep01.mkv", nil)
	req.Header.Set("Range", "bytes=4-9")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusPartialContent || rec.Body.String() != "456789" {
		t.Fatalf("Range GET = %d %q, want 206 %q", rec.Code, rec.Body.String(), "456789")
	}

	// 3. GET on directory must NOT serve an HTML web UI.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if strings.Contains(strings.ToLower(rec.Header().Get("Content-Type")), "text/html") && strings.Contains(rec.Body.String(), "<a href") {
		t.Fatalf("GET / must not serve HTML web directory UI")
	}

	// 4. Write methods must be rejected with 405 Method Not Allowed.
	for _, method := range []string{http.MethodPut, http.MethodDelete, "MKCOL", "MOVE", "COPY"} {
		req = httptest.NewRequest(method, "/Frieren/ep01.mkv", strings.NewReader("overwrite"))
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s status = %d, want 405", method, rec.Code)
		}
	}

	// 5. Hidden dotfile direct GET returns 404.
	req = httptest.NewRequest(http.MethodGet, "/.secret", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /.secret status = %d, want 404", rec.Code)
	}
}
