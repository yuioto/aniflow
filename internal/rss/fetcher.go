package rss

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mmcdole/gofeed"
	"github.com/yuioto/aniflow/internal/model"
)

var (
	reHexInfoHash  = regexp.MustCompile(`(?i)\b([0-9a-f]{40})\b`)
	reMagnetBTIH   = regexp.MustCompile(`(?i)xt=urn:btih:([0-9a-zA-Z]{32,40})`)
)

// Fetcher fetches and normalizes RSS/Atom feeds with optional HTTP proxy support.
type Fetcher struct {
	client *http.Client
}

// NewFetcher constructs an RSS Fetcher. httpProxy may be empty for direct connections.
func NewFetcher(httpProxy string, timeout time.Duration) (*Fetcher, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if strings.TrimSpace(httpProxy) != "" {
		u, err := url.Parse(httpProxy)
		if err != nil {
			return nil, fmt.Errorf("invalid http_proxy %q: %w", httpProxy, err)
		}
		transport.Proxy = http.ProxyURL(u)
	}
	return &Fetcher{
		client: &http.Client{
			Transport: transport,
			Timeout:   timeout,
		},
	}, nil
}

// HTTPClient exposes the underlying configured HTTP client (reused for downloading .torrent files).
func (f *Fetcher) HTTPClient() *http.Client { return f.client }

// Fetch downloads and parses feedURL into normalized model.FeedItems.
func (f *Fetcher) Fetch(ctx context.Context, feedName, feedURL string) ([]model.FeedItem, error) {
	fp := gofeed.NewParser()
	fp.Client = f.client
	fp.UserAgent = "aniflow/0.1"

	feed, err := fp.ParseURLWithContext(feedURL, ctx)
	if err != nil {
		return nil, fmt.Errorf("parse rss %q: %w", feedName, err)
	}

	items := make([]model.FeedItem, 0, len(feed.Items))
	for _, it := range feed.Items {
		item := normalizeItem(feedName, it)
		if item.TorrentURL == "" && item.Magnet == "" {
			continue
		}
		items = append(items, item)
	}
	return items, nil
}

func normalizeItem(feedName string, it *gofeed.Item) model.FeedItem {
	fi := model.FeedItem{
		FeedName:    feedName,
		GUID:        strings.TrimSpace(it.GUID),
		Title:       strings.TrimSpace(it.Title),
		Description: it.Description,
		Link:        strings.TrimSpace(it.Link),
		Parsed:      ParseTitle(it.Title),
		Facts:       map[string]any{},
	}

	if it.PublishedParsed != nil {
		fi.PublishedAt = *it.PublishedParsed
	}

	// Enclosures (Mikan / Nyaa standard torrent links).
	for _, enc := range it.Enclosures {
		u := strings.TrimSpace(enc.URL)
		if u == "" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(u), "magnet:") {
			if fi.Magnet == "" {
				fi.Magnet = u
			}
		} else if fi.TorrentURL == "" {
			fi.TorrentURL = u
		}
		if fi.Size == 0 && enc.Length != "" {
			if n, err := strconv.ParseInt(enc.Length, 10, 64); err == nil && n > 0 {
				fi.Size = n
			}
		}
	}

	// Fallback if link itself is a magnet or .torrent URL.
	if fi.Magnet == "" && strings.HasPrefix(strings.ToLower(fi.Link), "magnet:") {
		fi.Magnet = fi.Link
	}
	if fi.TorrentURL == "" && strings.HasSuffix(strings.ToLower(fi.Link), ".torrent") {
		fi.TorrentURL = fi.Link
	}

	// Parse Mikan custom extension: <torrent xmlns="https://mikanani.me/0.1/">
	for ns, exts := range it.Extensions {
		if !strings.Contains(strings.ToLower(ns), "mikan") && ns != "torrent" {
			continue
		}
		for _, ext := range exts["torrent"] {
			if fi.Size == 0 {
				if vals, ok := ext.Children["contentLength"]; ok && len(vals) > 0 {
					if n, err := strconv.ParseInt(strings.TrimSpace(vals[0].Value), 10, 64); err == nil && n > 0 {
						fi.Size = n
					}
				}
			}
			if fi.PublishedAt.IsZero() {
				if vals, ok := ext.Children["pubDate"]; ok && len(vals) > 0 {
					if t, err := parseFlexibleTime(vals[0].Value); err == nil {
						fi.PublishedAt = t
					}
				}
			}
		}
	}

	// Best-effort InfoHash extraction before downloading .torrent file.
	if fi.TorrentURL != "" {
		if m := reHexInfoHash.FindStringSubmatch(fi.TorrentURL); m != nil {
			fi.InfoHash = strings.ToLower(m[1])
		}
	}
	if fi.InfoHash == "" && fi.Magnet != "" {
		if m := reMagnetBTIH.FindStringSubmatch(fi.Magnet); m != nil {
			fi.InfoHash = strings.ToLower(m[1])
		}
	}

	if fi.GUID == "" {
		if fi.InfoHash != "" {
			fi.GUID = fi.InfoHash
		} else if fi.TorrentURL != "" {
			fi.GUID = fi.TorrentURL
		} else if fi.Magnet != "" {
			fi.GUID = fi.Magnet
		} else {
			fi.GUID = fi.Link
		}
	}

	return fi
}

func parseFlexibleTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	layouts := []string{
		time.RFC3339,
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
		time.RFC1123Z,
		time.RFC1123,
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unsupported time %q", s)
}
