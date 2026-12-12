package rss

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/yuioto/aniflow/internal/model"
)

var (
	// Unicode escapes keep source ASCII-only while still matching CJK fansub brackets
	// (\u3010/\u3011), full-width tilde (\uff5e), and episode markers (\u7b2c/\u8bdd/\u8a71/\u96c6).
	reLeadingTag   = regexp.MustCompile("^\\s*[\\[\\(\u3010]([^\\]\\)\u3011]+)[\\]\\)\u3011]\\s*")
	reResolution   = regexp.MustCompile(`(?i)\b(2160p|1080p|720p|480p|4k)\b`)
	reCodec        = regexp.MustCompile(`(?i)\b(HEVC|H\.?265|x265|AVC|H\.?264|x264|AV1)\b`)
	reBatchRange   = regexp.MustCompile("(?:[\\[\\(\u3010\\s-])(\\d{1,3})\\s*[-~\uff5e]\\s*(\\d{1,3})(?:[\\]\\)\u3011\\s]|$)")
	reDashEpisode  = regexp.MustCompile("\\s+-\\s+(\\d{1,3})(?:[vV](\\d))?(?:\\s|[\\[\\(\u3010]|$)")
	reBracketEp    = regexp.MustCompile("[\\[\\(\u3010](\\d{1,3})(?:[vV](\\d))?[\\]\\)\u3011]")
	reTextEpisode  = regexp.MustCompile("(?i)(?:EP|E|\u7b2c)\\s*(\\d{1,3})(?:[vV](\\d))?(?:\u8bdd|\u8a71|\u96c6)?")
	reTrailingTags = regexp.MustCompile("[\\[\\(\u3010][^\\]\\)\u3011]*[\\]\\)\u3011]")
	reMultiSpace   = regexp.MustCompile(`\s+`)
)

// ParseTitle extracts structured anime metadata (fansub, title, episode, resolution, codec)
// from common fansub release naming styles (Mikan, Nyaa, DMHY).
func ParseTitle(title string) model.ParsedAnime {
	res := model.ParsedAnime{Version: 1}
	s := strings.TrimSpace(title)
	if s == "" {
		return res
	}

	// 1. Leading fansub tag: "[LoliHouse] ..." or full-width bracketed fansub tags.
	rest := s
	if m := reLeadingTag.FindStringSubmatchIndex(rest); m != nil {
		res.Fansub = strings.TrimSpace(rest[m[2]:m[3]])
		rest = strings.TrimSpace(rest[m[1]:])
	}

	// 2. Resolution & Codec
	if m := reResolution.FindStringSubmatch(s); m != nil {
		r := strings.ToLower(m[1])
		if r == "4k" {
			r = "2160p"
		}
		res.Resolution = r
	}
	if m := reCodec.FindStringSubmatch(s); m != nil {
		c := strings.ToUpper(m[1])
		switch {
		case c == "HEVC" || c == "X265" || strings.HasPrefix(c, "H265") || strings.HasPrefix(c, "H.265"):
			res.Codec = "HEVC"
		case c == "AVC" || c == "X264" || strings.HasPrefix(c, "H264") || strings.HasPrefix(c, "H.264"):
			res.Codec = "AVC"
		default:
			res.Codec = c
		}
	}

	// 3. Batch range detection (e.g. [01-12] or 01~24)
	epCutIdx := len(rest)
	if m := reBatchRange.FindStringSubmatchIndex(rest); m != nil {
		res.IsBatch = true
		res.EpisodeRaw = rest[m[2]:m[3]] + "-" + rest[m[4]:m[5]]
		epCutIdx = min(epCutIdx, m[0])
	} else if m := reDashEpisode.FindStringSubmatchIndex(rest); m != nil {
		epStr := rest[m[2]:m[3]]
		res.Episode, _ = strconv.Atoi(epStr)
		res.EpisodeRaw = epStr
		if m[4] >= 0 {
			res.Version, _ = strconv.Atoi(rest[m[4]:m[5]])
		}
		epCutIdx = min(epCutIdx, m[0])
	} else if m := reBracketEp.FindStringSubmatchIndex(rest); m != nil {
		epStr := rest[m[2]:m[3]]
		// Avoid confusing resolutions like [1080] if ever bare.
		if ep, err := strconv.Atoi(epStr); err == nil && ep < 400 {
			res.Episode = ep
			res.EpisodeRaw = epStr
			if m[4] >= 0 {
				res.Version, _ = strconv.Atoi(rest[m[4]:m[5]])
			}
			epCutIdx = min(epCutIdx, m[0])
		}
	} else if m := reTextEpisode.FindStringSubmatchIndex(rest); m != nil {
		epStr := rest[m[2]:m[3]]
		res.Episode, _ = strconv.Atoi(epStr)
		res.EpisodeRaw = epStr
		if m[4] >= 0 {
			res.Version, _ = strconv.Atoi(rest[m[4]:m[5]])
		}
		epCutIdx = min(epCutIdx, m[0])
	}

	// 4. Clean anime title before the episode marker (or before first bracketed tag).
	animePart := rest[:epCutIdx]
	animePart = reTrailingTags.ReplaceAllString(animePart, " ")
	animePart = strings.Trim(animePart, " -_/|[]()\u3010\u3011")
	// If fansub provides bilingual "Primary Title / Alternate Title", keep the primary name.
	if parts := strings.Split(animePart, " / "); len(parts) > 1 && strings.TrimSpace(parts[0]) != "" {
		animePart = strings.TrimSpace(parts[0])
	}
	animePart = reMultiSpace.ReplaceAllString(animePart, " ")
	res.Anime = strings.TrimSpace(animePart)

	res.Valid = res.Anime != "" && (res.Episode > 0 || res.IsBatch)
	return res
}
