package rss_test

import (
	"testing"

	"github.com/yuioto/aniflow/internal/rss"
)

func TestParseTitle(t *testing.T) {
	tests := []struct {
		title      string
		fansub     string
		anime      string
		episode    int
		version    int
		resolution string
		codec      string
		isBatch    bool
		valid      bool
	}{
		{
			title:      "[LoliHouse] Sousou no Frieren / Frieren Beyond Journey's End - 05 [WebRip 1080p HEVC-10bit][Sub]",
			fansub:     "LoliHouse",
			anime:      "Sousou no Frieren",
			episode:    5,
			version:    1,
			resolution: "1080p",
			codec:      "HEVC",
			valid:      true,
		},
		{
			title:      "[ANi] Dandadan - 12v2 [1080P][Baha][WEB-DL][AAC AVC][CHT]",
			fansub:     "ANi",
			anime:      "Dandadan",
			episode:    12,
			version:    2,
			resolution: "1080p",
			codec:      "AVC",
			valid:      true,
		},
		{
			title:      "\u3010Sakurato\u3011Makeine [08][1080p][Sub]",
			fansub:     "Sakurato",
			anime:      "Makeine",
			episode:    8,
			version:    1,
			resolution: "1080p",
			valid:      true,
		},
		{
			title:      "[Nekomoe] Bocchi the Rock! / BTR [01-12][2160p][x265][Dual]",
			fansub:     "Nekomoe",
			anime:      "Bocchi the Rock!",
			episode:    0,
			version:    1,
			resolution: "2160p",
			codec:      "HEVC",
			isBatch:    true,
			valid:      true,
		},
	}

	for _, tc := range tests {
		got := rss.ParseTitle(tc.title)
		if got.Fansub != tc.fansub ||
			got.Anime != tc.anime ||
			got.Episode != tc.episode ||
			got.Version != tc.version ||
			got.Resolution != tc.resolution ||
			got.Codec != tc.codec ||
			got.IsBatch != tc.isBatch ||
			got.Valid != tc.valid {
			t.Errorf("ParseTitle(%q) = %+v, want fansub=%q anime=%q ep=%d v=%d res=%q codec=%q batch=%v valid=%v",
				tc.title, got, tc.fansub, tc.anime, tc.episode, tc.version, tc.resolution, tc.codec, tc.isBatch, tc.valid)
		}
	}
}
