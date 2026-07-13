package logger

import (
	"log/slog"
	"os"
)

// Logger wraps slog.Logger. Keeping this thin wrapper (instead of using
//. *slog.Logger directly everywhere) means a future switch to a different
// logging library only touches this file.
type Logger struct {
	*slog.Logger
}

// New builds a JSON-structured logger writing to stdout — the standard
// choice for anything meant to run in a container / behind log aggregation.
func New(level string) *Logger {
	var lvl slog.Level
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}

	handler := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: lvl,
	})

	return &Logger{Logger: slog.New(handler)}
}

// WithRequestID returns a child logger that tags every subsequent log
// line with a request ID — handy for tracing one HTTP request through
// multiple log statements.
func (l *Logger) WithRequestID(requestID string) *Logger {
	return &Logger{Logger: l.Logger.With("request_id", requestID)}
}
