package logger

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
)

const (
	LevelInfo  = "info"
	LevelWarn  = "warn"
	LevelError = "error"
	LevelDebug = "debug"
)

// Entry represents a single structured log line stored in memory.
type Entry struct {
	ID      uint64 `json:"id"`
	Time    string `json:"time"`
	Level   string `json:"level"`
	Scope   string `json:"scope"`
	Message string `json:"message"`
}

// RingLogger keeps the most recent N log entries in memory and echoes to stdout.
type RingLogger struct {
	mu      sync.RWMutex
	entries []Entry
	max     int
	nextID  uint64
	debug   bool
}

func New(maxEntries int, debug bool) *RingLogger {
	if maxEntries <= 0 {
		maxEntries = 500
	}
	return &RingLogger{
		entries: make([]Entry, 0, maxEntries),
		max:     maxEntries,
		nextID:  1,
		debug:   debug,
	}
}

func (l *RingLogger) SetDebug(v bool) {
	l.mu.Lock()
	l.debug = v
	l.mu.Unlock()
}

func (l *RingLogger) Log(level, scope, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	now := time.Now().UTC()

	l.mu.Lock()
	if level == LevelDebug && !l.debug {
		l.mu.Unlock()
		return
	}
	e := Entry{
		ID:      l.nextID,
		Time:    now.Format(time.RFC3339),
		Level:   level,
		Scope:   scope,
		Message: msg,
	}
	l.nextID++
	if len(l.entries) >= l.max {
		copy(l.entries, l.entries[1:])
		l.entries[len(l.entries)-1] = e
	} else {
		l.entries = append(l.entries, e)
	}
	l.mu.Unlock()

	log.Printf("[%s] [%s] %s", strings.ToUpper(level), scope, msg)
}

func (l *RingLogger) Info(scope, format string, args ...any) {
	l.Log(LevelInfo, scope, format, args...)
}

func (l *RingLogger) Warn(scope, format string, args ...any) {
	l.Log(LevelWarn, scope, format, args...)
}

func (l *RingLogger) Error(scope, format string, args ...any) {
	l.Log(LevelError, scope, format, args...)
}

func (l *RingLogger) Debug(scope, format string, args ...any) {
	l.Log(LevelDebug, scope, format, args...)
}

// List returns entries optionally filtered by level and limited to maxCount (newest first).
func (l *RingLogger) List(level string, limit int) []Entry {
	l.mu.RLock()
	defer l.mu.RUnlock()

	if limit <= 0 || limit > l.max {
		limit = l.max
	}
	level = strings.ToLower(strings.TrimSpace(level))
	out := make([]Entry, 0, min(limit, len(l.entries)))
	for i := len(l.entries) - 1; i >= 0 && len(out) < limit; i-- {
		if level != "" && level != "all" && l.entries[i].Level != level {
			continue
		}
		out = append(out, l.entries[i])
	}
	return out
}

func (l *RingLogger) Clear() {
	l.mu.Lock()
	l.entries = l.entries[:0]
	l.mu.Unlock()
}
