package logger

import (
	"context"
	"log/slog"
	"os"
	"strings"
)

var sensitiveKeys = map[string]bool{
	"password":         true,
	"current_password": true,
	"new_password":     true,
	"token":            true,
	"access_token":     true,
	"refresh_token":    true,
	"temp_token":       true,
	"secret":           true,
	"otp":              true,
	"authorization":    true,
	"jwt_secret":       true,
	"redis_password":   true,
}

type MaskingHandler struct {
	slog.Handler
}

func NewMaskingHandler(h slog.Handler) *MaskingHandler {
	return &MaskingHandler{Handler: h}
}

func (m *MaskingHandler) Handle(ctx context.Context, r slog.Record) error {
	newRecord := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	r.Attrs(func(a slog.Attr) bool {
		newRecord.AddAttrs(maskAttr(a))
		return true
	})
	return m.Handler.Handle(ctx, newRecord)
}

func (m *MaskingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	masked := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		masked[i] = maskAttr(a)
	}
	return NewMaskingHandler(m.Handler.WithAttrs(masked))
}

func (m *MaskingHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return m
	}
	return NewMaskingHandler(m.Handler.WithGroup(name))
}

func maskAttr(a slog.Attr) slog.Attr {
	if sensitiveKeys[strings.ToLower(a.Key)] {
		return slog.String(a.Key, "[REDACTED]")
	}
	if a.Value.Kind() == slog.KindGroup {
		attrs := a.Value.Group()
		masked := make([]any, len(attrs))
		for i, attr := range attrs {
			masked[i] = maskAttr(attr)
		}
		return slog.Group(a.Key, masked...)
	}
	return a
}

func New(isProduction bool) *slog.Logger {
	opts := &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}

	var baseHandler slog.Handler
	if isProduction {
		baseHandler = slog.NewJSONHandler(os.Stdout, opts)
	} else {
		baseHandler = slog.NewTextHandler(os.Stdout, opts)
	}

	return slog.New(NewMaskingHandler(baseHandler))
}

func Audit(ctx context.Context, log *slog.Logger, event string, args ...any) {
	if log == nil {
		return
	}
	allArgs := append([]any{slog.Bool("audit_event", true), slog.String("event", event)}, args...)
	log.InfoContext(ctx, "SECURITY_AUDIT: "+event, allArgs...)
}
