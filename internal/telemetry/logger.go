package telemetry

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/database"
	"go.opentelemetry.io/otel/trace"
)

// TraceHandler wraps a slog.Handler and automatically enriches log records
// with OpenTelemetry trace_id and span_id when a valid span is in context.
type TraceHandler struct {
	slog.Handler
}

// NewTraceHandler wraps an existing slog.Handler with OpenTelemetry trace injection.
func NewTraceHandler(h slog.Handler) *TraceHandler {
	return &TraceHandler{Handler: h}
}

func (h *TraceHandler) Handle(ctx context.Context, r slog.Record) error {
	if span := trace.SpanFromContext(ctx); span.SpanContext().IsValid() {
		r.AddAttrs(
			slog.String("trace_id", span.SpanContext().TraceID().String()),
			slog.String("span_id", span.SpanContext().SpanID().String()),
		)
	}
	return h.Handler.Handle(ctx, r)
}

func (h *TraceHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &TraceHandler{Handler: h.Handler.WithAttrs(attrs)}
}

func (h *TraceHandler) WithGroup(name string) slog.Handler {
	return &TraceHandler{Handler: h.Handler.WithGroup(name)}
}

// dbSinkState is shared by a DBLogSink and every handler derived from it via WithAttrs/WithGroup.
type dbSinkState struct {
	logChan  chan dbLogItem
	done     chan struct{}
	finished chan struct{}
	stopOnce sync.Once
}

// DBLogSink wraps a handler and mirrors log records asynchronously to system_logs table
type DBLogSink struct {
	slog.Handler
	state *dbSinkState
}

type dbLogItem struct {
	timestamp  time.Time
	attributes map[string]interface{}
	level      string
	message    string
	traceID    string
	spanID     string
}

var (
	activeSinkMu sync.Mutex
	activeSink   *dbSinkState
)

func NewDBLogSink(base slog.Handler, db *database.DB) *DBLogSink {
	state := &dbSinkState{
		logChan:  make(chan dbLogItem, 1000),
		done:     make(chan struct{}),
		finished: make(chan struct{}),
	}

	go state.worker(db)
	return &DBLogSink{Handler: base, state: state}
}

func (s *DBLogSink) Handle(ctx context.Context, r slog.Record) error {
	var traceID, spanID string
	attrs := make(map[string]interface{})

	r.Attrs(func(a slog.Attr) bool {
		switch a.Key {
		case "trace_id":
			traceID = a.Value.String()
		case "span_id":
			spanID = a.Value.String()
		default:
			attrs[a.Key] = a.Value.Any()
		}
		return true
	})

	select {
	case <-s.state.done:
		// Sink stopped during shutdown; only the base handler receives the record.
	case s.state.logChan <- dbLogItem{
		timestamp:  r.Time,
		level:      r.Level.String(),
		message:    r.Message,
		traceID:    traceID,
		spanID:     spanID,
		attributes: attrs,
	}:
	default:
		// Drop log if buffer full to avoid blocking server
	}

	return s.Handler.Handle(ctx, r)
}

func (s *DBLogSink) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &DBLogSink{Handler: s.Handler.WithAttrs(attrs), state: s.state}
}

func (s *DBLogSink) WithGroup(name string) slog.Handler {
	return &DBLogSink{Handler: s.Handler.WithGroup(name), state: s.state}
}

func (st *dbSinkState) worker(db *database.DB) {
	defer close(st.finished)

	for {
		select {
		case item := <-st.logChan:
			st.write(db, &item)
		case <-st.done:
			// Flush whatever is already buffered, then exit.
			for {
				select {
				case item := <-st.logChan:
					st.write(db, &item)
				default:
					return
				}
			}
		}
	}
}

func (st *dbSinkState) write(db *database.DB, item *dbLogItem) {
	const query = `
		INSERT INTO system_logs (id, timestamp, level, message, trace_id, span_id, attributes)
		VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)
	`
	attrJSON, err := json.Marshal(item.attributes)
	if err != nil {
		attrJSON = []byte("{}")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_, _ = db.Pool.Exec(ctx, query,
		uuid.New(), item.timestamp, item.level, item.message, item.traceID, item.spanID, string(attrJSON),
	)
	cancel()
}

// stop signals the worker to flush and exit, waiting up to timeout for it to finish.
func (st *dbSinkState) stop(timeout time.Duration) {
	st.stopOnce.Do(func() { close(st.done) })
	select {
	case <-st.finished:
	case <-time.After(timeout):
	}
}

// CloseDBLogSink stops the asynchronous database log worker. Call it before closing the DB pool.
func CloseDBLogSink(timeout time.Duration) {
	activeSinkMu.Lock()
	st := activeSink
	activeSink = nil
	activeSinkMu.Unlock()

	if st != nil {
		st.stop(timeout)
	}
}

// InitLogger configures and returns the global slog logger with trace correlation.
func InitLogger(env string, db ...*database.DB) *slog.Logger {
	var baseHandler slog.Handler
	opts := &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}

	if env == "development" {
		opts.Level = slog.LevelDebug
		baseHandler = slog.NewTextHandler(os.Stdout, opts)
	} else {
		baseHandler = slog.NewJSONHandler(os.Stdout, opts)
	}

	wrapped := NewTraceHandler(baseHandler)
	if len(db) > 0 && db[0] != nil {
		sink := NewDBLogSink(wrapped, db[0])

		// Replace (and stop) any previously installed sink so its worker does not linger.
		activeSinkMu.Lock()
		prev := activeSink
		activeSink = sink.state
		activeSinkMu.Unlock()
		if prev != nil {
			prev.stop(time.Second)
		}

		logger := slog.New(sink)
		slog.SetDefault(logger)
		return logger
	}

	logger := slog.New(wrapped)
	slog.SetDefault(logger)
	return logger
}
