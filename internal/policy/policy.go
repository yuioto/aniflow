package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/vm"
	"github.com/yuioto/aniflow/internal/model"
	"github.com/yuioto/aniflow/pkg/guard"
)

// FeedEnv is the strongly-typed evaluation environment for feed.expr.
type FeedEnv struct {
	Items    []model.FeedItem    `expr:"items"`
	Torrents []model.TorrentView `expr:"torrents"`
	History  []model.HistoryItem `expr:"history"`
	Sys      model.SystemView    `expr:"sys"`
}

// ManageEnv is the strongly-typed evaluation environment for manage.expr.
type ManageEnv struct {
	Torrents []model.TorrentView `expr:"torrents"`
	Sys      model.SystemView    `expr:"sys"`
}

// PeerEnv is the strongly-typed evaluation environment for peer.expr.
type PeerEnv struct {
	Peers []guard.PeerView `expr:"peers"`
}

// FeedProgram holds a compiled feed.expr script and its content hash.
type FeedProgram struct {
	prog *vm.Program
	hash string
}

// Hash returns the SHA-256 hex digest of the compiled script source.
func (p *FeedProgram) Hash() string { return p.hash }

// CompileFeed compiles a feed.expr source string with full static type checking.
func CompileFeed(source string) (*FeedProgram, error) {
	opts := append([]expr.Option{expr.Env(FeedEnv{})}, commonFunctions()...)
	opts = append(opts, feedActionFunctions()...)
	prog, err := expr.Compile(source, opts...)
	if err != nil {
		return nil, fmt.Errorf("compile feed.expr: %w", err)
	}
	return &FeedProgram{prog: prog, hash: hashString(source)}, nil
}

// CompileFeedFile reads and compiles a feed.expr file.
func CompileFeedFile(path string) (*FeedProgram, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return CompileFeed(string(b))
}

// Eval runs feed.expr against env and returns normalized declarative Actions.
func (p *FeedProgram) Eval(env FeedEnv) ([]model.Action, error) {
	if p == nil || p.prog == nil {
		return nil, nil
	}
	out, err := expr.Run(p.prog, env)
	if err != nil {
		return nil, fmt.Errorf("eval feed.expr: %w", err)
	}
	return toModelActions(out)
}

// ManageProgram holds a compiled manage.expr script.
type ManageProgram struct {
	prog *vm.Program
	hash string
}

// CompileManage compiles a manage.expr source string with static type checking.
func CompileManage(source string) (*ManageProgram, error) {
	opts := append([]expr.Option{expr.Env(ManageEnv{})}, commonFunctions()...)
	opts = append(opts, manageActionFunctions()...)
	prog, err := expr.Compile(source, opts...)
	if err != nil {
		return nil, fmt.Errorf("compile manage.expr: %w", err)
	}
	return &ManageProgram{prog: prog, hash: hashString(source)}, nil
}

// CompileManageFile reads and compiles a manage.expr file.
func CompileManageFile(path string) (*ManageProgram, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return CompileManage(string(b))
}

// Eval runs manage.expr against env and returns normalized declarative Actions.
func (p *ManageProgram) Eval(env ManageEnv) ([]model.Action, error) {
	if p == nil || p.prog == nil {
		return nil, nil
	}
	out, err := expr.Run(p.prog, env)
	if err != nil {
		return nil, fmt.Errorf("eval manage.expr: %w", err)
	}
	return toModelActions(out)
}

// PeerRule wraps a compiled peer.expr script as a guard.Rule.
type PeerRule struct {
	name string
	prog *vm.Program
}

// CompilePeerRule compiles a peer.expr script into a guard.Rule.
func CompilePeerRule(name, source string) (*PeerRule, error) {
	if name == "" {
		name = "expr.peer"
	}
	opts := append([]expr.Option{expr.Env(PeerEnv{})}, commonFunctions()...)
	opts = append(opts, peerActionFunctions(name)...)
	prog, err := expr.Compile(source, opts...)
	if err != nil {
		return nil, fmt.Errorf("compile peer.expr: %w", err)
	}
	return &PeerRule{name: name, prog: prog}, nil
}

// CompilePeerRuleFile reads and compiles a peer.expr file.
func CompilePeerRuleFile(path string) (*PeerRule, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return CompilePeerRule("expr.peer", string(b))
}

func (r *PeerRule) Name() string { return r.name }

func (r *PeerRule) Evaluate(_ context.Context, peers []guard.PeerView) []guard.Action {
	if r == nil || r.prog == nil {
		return nil
	}
	out, err := expr.Run(r.prog, PeerEnv{Peers: peers})
	if err != nil {
		return nil
	}
	acts, err := toGuardActions(out)
	if err != nil {
		return nil
	}
	return acts
}

func commonFunctions() []expr.Option {
	return []expr.Option{
		expr.Function("kb", func(params ...any) (any, error) {
			return int64(toFloat64(params[0]) * 1024), nil
		}, new(func(int) int64), new(func(float64) int64)),
		expr.Function("mb", func(params ...any) (any, error) {
			return int64(toFloat64(params[0]) * 1024 * 1024), nil
		}, new(func(int) int64), new(func(float64) int64)),
		expr.Function("gb", func(params ...any) (any, error) {
			return int64(toFloat64(params[0]) * 1024 * 1024 * 1024), nil
		}, new(func(int) int64), new(func(float64) int64)),
		expr.Function("seconds", func(params ...any) (any, error) {
			return time.Duration(toFloat64(params[0]) * float64(time.Second)), nil
		}, new(func(int) time.Duration), new(func(float64) time.Duration)),
		expr.Function("minutes", func(params ...any) (any, error) {
			return time.Duration(toFloat64(params[0]) * float64(time.Minute)), nil
		}, new(func(int) time.Duration), new(func(float64) time.Duration)),
		expr.Function("hours", func(params ...any) (any, error) {
			return time.Duration(toFloat64(params[0]) * float64(time.Hour)), nil
		}, new(func(int) time.Duration), new(func(float64) time.Duration)),
		expr.Function("days", func(params ...any) (any, error) {
			return time.Duration(toFloat64(params[0]) * float64(24*time.Hour)), nil
		}, new(func(int) time.Duration), new(func(float64) time.Duration)),
		expr.Function("lower", func(params ...any) (any, error) {
			return strings.ToLower(fmt.Sprint(params[0])), nil
		}, new(func(string) string)),
		expr.Function("fact", func(params ...any) (any, error) {
			m, ok := params[0].(map[string]any)
			if !ok || m == nil {
				return params[2], nil
			}
			k := fmt.Sprint(params[1])
			if v, exists := m[k]; exists && v != nil {
				return v, nil
			}
			return params[2], nil
		}, new(func(map[string]any, string, any) any)),
		expr.Function("has_episode", func(params ...any) (any, error) {
			torrents, _ := params[0].([]model.TorrentView)
			history, _ := params[1].([]model.HistoryItem)
			anime := strings.ToLower(strings.TrimSpace(fmt.Sprint(params[2])))
			ep := int(toInt64(params[3]))
			if anime == "" || ep <= 0 {
				return false, nil
			}
			for _, t := range torrents {
				if t.Parsed.Episode == ep && strings.ToLower(strings.TrimSpace(t.Parsed.Anime)) == anime {
					return true, nil
				}
			}
			for _, h := range history {
				if h.Parsed.Episode == ep && strings.ToLower(strings.TrimSpace(h.Parsed.Anime)) == anime {
					return true, nil
				}
			}
			return false, nil
		}, new(func([]model.TorrentView, []model.HistoryItem, string, int) bool)),
		// Shared notification / external hook actions available in both feed.expr and manage.expr.
		expr.Function("notify", func(params ...any) (any, error) {
			act := model.Action{
				Kind:     model.ActionNotify,
				DedupKey: fmt.Sprint(params[0]),
				Message:  fmt.Sprint(params[1]),
				Level:    "info",
			}
			if len(params) >= 3 {
				if opts, ok := params[2].(map[string]any); ok {
					applyHookOpts(&act, opts)
				}
			}
			return act, nil
		},
			new(func(string, string) model.Action),
			new(func(string, string, map[string]any) model.Action),
		),
		expr.Function("webhook", func(params ...any) (any, error) {
			act := model.Action{
				Kind:     model.ActionWebhook,
				HookName: fmt.Sprint(params[0]),
			}
			if m, ok := params[1].(map[string]any); ok {
				act.Data = m
			}
			if len(params) >= 3 {
				if opts, ok := params[2].(map[string]any); ok {
					applyHookOpts(&act, opts)
				}
			}
			return act, nil
		},
			new(func(string, map[string]any) model.Action),
			new(func(string, map[string]any, map[string]any) model.Action),
		),
		expr.Function("exec", func(params ...any) (any, error) {
			act := model.Action{
				Kind:     model.ActionExec,
				HookName: fmt.Sprint(params[0]),
			}
			if m, ok := params[1].(map[string]any); ok {
				act.Data = m
			}
			if len(params) >= 3 {
				if opts, ok := params[2].(map[string]any); ok {
					applyHookOpts(&act, opts)
				}
			}
			return act, nil
		},
			new(func(string, map[string]any) model.Action),
			new(func(string, map[string]any, map[string]any) model.Action),
		),
	}
}

func feedActionFunctions() []expr.Option {
	return []expr.Option{
		expr.Function("download", func(params ...any) (any, error) {
			item, ok := params[0].(model.FeedItem)
			if !ok {
				return nil, fmt.Errorf("download: first argument must be FeedItem")
			}
			cp := item
			act := model.Action{
				Kind:    model.ActionDownload,
				Item:    &cp,
				MaxDown: -1,
				MaxUp:   -1,
			}
			if len(params) >= 2 {
				if opts, ok := params[1].(map[string]any); ok {
					if v, ok := opts["dir"].(string); ok {
						act.Dir = v
					}
					if v, ok := opts["tags"]; ok {
						act.Tags = toStringSlice(v)
					}
					if v, ok := opts["max_down"]; ok {
						act.MaxDown = toInt64(v)
					}
					if v, ok := opts["max_up"]; ok {
						act.MaxUp = toInt64(v)
					}
					if v, ok := opts["reason"].(string); ok {
						act.Reason = v
					}
				}
			}
			return act, nil
		},
			new(func(model.FeedItem) model.Action),
			new(func(model.FeedItem, map[string]any) model.Action),
		),
	}
}

func manageActionFunctions() []expr.Option {
	torrentAction := func(kind model.ActionKind) func(params ...any) (any, error) {
		return func(params ...any) (any, error) {
			tv, ok := params[0].(model.TorrentView)
			if !ok {
				return nil, fmt.Errorf("%s: first argument must be TorrentView", kind)
			}
			act := model.Action{
				Kind:     kind,
				InfoHash: tv.InfoHash,
				MaxDown:  -1,
				MaxUp:    -1,
			}
			if len(params) >= 2 {
				act.Reason = fmt.Sprint(params[1])
			}
			return act, nil
		}
	}

	return []expr.Option{
		expr.Function("drop", torrentAction(model.ActionDrop),
			new(func(model.TorrentView) model.Action),
			new(func(model.TorrentView, string) model.Action),
		),
		expr.Function("delete", torrentAction(model.ActionDelete),
			new(func(model.TorrentView) model.Action),
			new(func(model.TorrentView, string) model.Action),
		),
		expr.Function("pause", torrentAction(model.ActionPause),
			new(func(model.TorrentView) model.Action),
			new(func(model.TorrentView, string) model.Action),
		),
		expr.Function("resume", torrentAction(model.ActionResume),
			new(func(model.TorrentView) model.Action),
			new(func(model.TorrentView, string) model.Action),
		),
		expr.Function("limit", func(params ...any) (any, error) {
			tv, ok := params[0].(model.TorrentView)
			if !ok {
				return nil, fmt.Errorf("limit: first argument must be TorrentView")
			}
			act := model.Action{
				Kind:     model.ActionLimit,
				InfoHash: tv.InfoHash,
				MaxDown:  -1,
				MaxUp:    -1,
			}
			if opts, ok := params[1].(map[string]any); ok {
				if v, exists := opts["up"]; exists {
					act.MaxUp = toInt64(v)
				}
				if v, exists := opts["down"]; exists {
					act.MaxDown = toInt64(v)
				}
			}
			return act, nil
		}, new(func(model.TorrentView, map[string]any) model.Action)),
		expr.Function("tag", func(params ...any) (any, error) {
			tv, ok := params[0].(model.TorrentView)
			if !ok {
				return nil, fmt.Errorf("tag: first argument must be TorrentView")
			}
			return model.Action{
				Kind:     model.ActionTag,
				InfoHash: tv.InfoHash,
				Tags:     toStringSlice(params[1]),
			}, nil
		}, new(func(model.TorrentView, []any) model.Action), new(func(model.TorrentView, []string) model.Action)),
	}
}

func peerActionFunctions(ruleName string) []expr.Option {
	return []expr.Option{
		expr.Function("ban_ip", func(params ...any) (any, error) {
			pv, ok := params[0].(guard.PeerView)
			if !ok {
				return nil, fmt.Errorf("ban_ip: first argument must be PeerView")
			}
			ttl, _ := params[1].(time.Duration)
			reason := fmt.Sprint(params[2])
			return guard.BanIP(pv, ttl, ruleName, reason), nil
		}, new(func(guard.PeerView, time.Duration, string) guard.Action)),
		expr.Function("ban_subnet", func(params ...any) (any, error) {
			pv, ok := params[0].(guard.PeerView)
			if !ok {
				return nil, fmt.Errorf("ban_subnet: first argument must be PeerView")
			}
			ttl, _ := params[1].(time.Duration)
			reason := fmt.Sprint(params[2])
			return guard.BanSubnet(pv, ttl, ruleName, reason), nil
		}, new(func(guard.PeerView, time.Duration, string) guard.Action)),
	}
}

func applyHookOpts(act *model.Action, opts map[string]any) {
	if v, ok := opts["level"].(string); ok {
		act.Level = v
	}
	if v, ok := opts["cooldown"].(time.Duration); ok {
		act.Cooldown = v
	}
	if v, ok := opts["key"].(string); ok && v != "" {
		act.DedupKey = v
	}
	if v, ok := opts["data"].(map[string]any); ok {
		act.Data = v
	}
}

func toModelActions(out any) ([]model.Action, error) {
	if out == nil {
		return nil, nil
	}
	switch v := out.(type) {
	case model.Action:
		return []model.Action{v}, nil
	case []model.Action:
		return v, nil
	case []any:
		res := make([]model.Action, 0, len(v))
		for i, elem := range v {
			if elem == nil {
				continue
			}
			act, ok := elem.(model.Action)
			if !ok {
				return nil, fmt.Errorf("result[%d] has unexpected type %T (expected model.Action)", i, elem)
			}
			res = append(res, act)
		}
		return res, nil
	default:
		return nil, fmt.Errorf("script returned unsupported type %T (expected []Action)", out)
	}
}

func toGuardActions(out any) ([]guard.Action, error) {
	if out == nil {
		return nil, nil
	}
	switch v := out.(type) {
	case guard.Action:
		return []guard.Action{v}, nil
	case []guard.Action:
		return v, nil
	case []any:
		res := make([]guard.Action, 0, len(v))
		for i, elem := range v {
			if elem == nil {
				continue
			}
			act, ok := elem.(guard.Action)
			if !ok {
				return nil, fmt.Errorf("result[%d] has unexpected type %T (expected guard.Action)", i, elem)
			}
			res = append(res, act)
		}
		return res, nil
	default:
		return nil, fmt.Errorf("peer script returned unsupported type %T", out)
	}
}

func toFloat64(v any) float64 {
	switch x := v.(type) {
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case float64:
		return x
	case float32:
		return float64(x)
	default:
		return 0
	}
}

func toInt64(v any) int64 {
	switch x := v.(type) {
	case int:
		return int64(x)
	case int64:
		return x
	case float64:
		return int64(x)
	default:
		return 0
	}
}

func toStringSlice(v any) []string {
	switch s := v.(type) {
	case []string:
		return s
	case []any:
		out := make([]string, 0, len(s))
		for _, elem := range s {
			str := strings.TrimSpace(fmt.Sprint(elem))
			if str != "" {
				out = append(out, str)
			}
		}
		return out
	default:
		return nil
	}
}

func hashString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
