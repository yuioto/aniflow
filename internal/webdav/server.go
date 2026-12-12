package webdav

import (
	"context"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	xwebdav "golang.org/x/net/webdav"
)

// NewHandler returns a strictly read-only, pure-protocol WebDAV http.Handler
// serving rootDir (no HTML directory listing / web UI).
// Only OPTIONS, HEAD, GET (with Range seeking), and PROPFIND are permitted.
func NewHandler(rootDir, prefix string) http.Handler {
	h := &xwebdav.Handler{
		Prefix:     prefix,
		FileSystem: readOnlyFS{base: xwebdav.Dir(rootDir)},
		LockSystem: xwebdav.NewMemLS(),
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodOptions, http.MethodHead, http.MethodGet, "PROPFIND":
			// Advertise WebDAV Class 1 (read-only, no LOCK support needed).
			w.Header().Set("DAV", "1")
			w.Header().Set("Allow", "OPTIONS, HEAD, GET, PROPFIND")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusOK)
				return
			}
			h.ServeHTTP(w, r)
		default:
			w.Header().Set("Allow", "OPTIONS, HEAD, GET, PROPFIND")
			http.Error(w, "read-only webdav", http.StatusMethodNotAllowed)
		}
	})
}

// NewServer constructs an HTTP server tuned for long video Range streaming.
func NewServer(listenAddr, rootDir, prefix string) *http.Server {
	return &http.Server{
		Addr:              listenAddr,
		Handler:           NewHandler(rootDir, prefix),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		// WriteTimeout intentionally 0 so long anime streams are never interrupted.
	}
}

// readOnlyFS wraps webdav.Dir to block all mutations at the FS layer and hide dotfiles.
type readOnlyFS struct {
	base xwebdav.Dir
}

func (fs readOnlyFS) Mkdir(_ context.Context, _ string, _ os.FileMode) error {
	return os.ErrPermission
}

func (fs readOnlyFS) RemoveAll(_ context.Context, _ string) error {
	return os.ErrPermission
}

func (fs readOnlyFS) Rename(_ context.Context, _, _ string) error {
	return os.ErrPermission
}

func (fs readOnlyFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	if isHiddenPath(name) {
		return nil, os.ErrNotExist
	}
	return fs.base.Stat(ctx, name)
}

func (fs readOnlyFS) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (xwebdav.File, error) {
	if flag&(os.O_WRONLY|os.O_RDWR|os.O_APPEND|os.O_CREATE|os.O_TRUNC) != 0 {
		return nil, os.ErrPermission
	}
	if isHiddenPath(name) {
		return nil, os.ErrNotExist
	}
	f, err := fs.base.OpenFile(ctx, name, os.O_RDONLY, perm)
	if err != nil {
		return nil, err
	}
	return filteredFile{File: f}, nil
}

type filteredFile struct {
	xwebdav.File
}

func (f filteredFile) Readdir(count int) ([]os.FileInfo, error) {
	infos, err := f.File.Readdir(count)
	if len(infos) == 0 {
		return infos, err
	}
	out := infos[:0]
	for _, info := range infos {
		if strings.HasPrefix(info.Name(), ".") {
			continue
		}
		out = append(out, info)
	}
	return out, err
}

func isHiddenPath(name string) bool {
	clean := path.Clean("/" + name)
	for _, seg := range strings.Split(clean, "/") {
		if strings.HasPrefix(seg, ".") && seg != "." && seg != ".." {
			return true
		}
	}
	return false
}
