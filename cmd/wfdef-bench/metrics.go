package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"io/ioutil"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

type appEvent struct {
	Direction  string
	TraceID    string
	Label      string
	EventIndex int
	TimeMS     int64
	Size       int
	Note       string
}

type wireEvent struct {
	Direction string
	Bytes     int
	Op        string
}

type resultRecorder struct {
	outDir    string
	role      string
	transport string
	start     time.Time

	appFile  *os.File
	wireFile *os.File
	appCSV   *csv.Writer
	wireCSV  *csv.Writer

	mu             sync.Mutex
	appEvents      int64
	wireEvents     int64
	appBytes       int64
	wireBytesRead  int64
	wireBytesWrite int64
	errors         []string
	firstEvent     time.Time
	lastEvent      time.Time
}

type summaryInput struct {
	Role              string
	Transport         string
	OutDir            string
	StateDir          string
	ListenAddr        string
	Addr              string
	TracePath         string
	ClientArgsPath    string
	TraceCount        int
	ConnectionSuccess bool
	Front             *frontParams
}

func newResultRecorder(outDir, role, transport string) (*resultRecorder, error) {
	if err := os.MkdirAll(outDir, 0700); err != nil {
		return nil, err
	}
	appFile, err := os.Create(filepath.Join(outDir, "app_events.csv"))
	if err != nil {
		return nil, err
	}
	wireFile, err := os.Create(filepath.Join(outDir, "wire_events.csv"))
	if err != nil {
		appFile.Close()
		return nil, err
	}

	rec := &resultRecorder{
		outDir:    outDir,
		role:      role,
		transport: transport,
		start:     time.Now(),
		appFile:   appFile,
		wireFile:  wireFile,
		appCSV:    csv.NewWriter(appFile),
		wireCSV:   csv.NewWriter(wireFile),
	}
	if err := rec.appCSV.Write([]string{"time_unix_ns", "elapsed_ms", "role", "event", "direction", "trace_id", "label", "event_index", "trace_time_ms", "size", "note"}); err != nil {
		rec.Close()
		return nil, err
	}
	if err := rec.wireCSV.Write([]string{"time_unix_ns", "elapsed_ms", "role", "event", "direction", "bytes", "op"}); err != nil {
		rec.Close()
		return nil, err
	}
	rec.appCSV.Flush()
	rec.wireCSV.Flush()
	return rec, nil
}

func (r *resultRecorder) RecordApp(ev appEvent) {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.markEventLocked(now)
	r.appEvents++
	if ev.Note != "drain" {
		r.appBytes += int64(ev.Size)
	}
	_ = r.appCSV.Write([]string{
		strconv.FormatInt(now.UnixNano(), 10),
		formatElapsedMS(now.Sub(r.start)),
		r.role,
		"app",
		ev.Direction,
		ev.TraceID,
		ev.Label,
		strconv.Itoa(ev.EventIndex),
		strconv.FormatInt(ev.TimeMS, 10),
		strconv.Itoa(ev.Size),
		ev.Note,
	})
}

func (r *resultRecorder) RecordWire(ev wireEvent) {
	if ev.Bytes <= 0 {
		return
	}
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.markEventLocked(now)
	r.wireEvents++
	if ev.Direction == "read" {
		r.wireBytesRead += int64(ev.Bytes)
	} else if ev.Direction == "write" {
		r.wireBytesWrite += int64(ev.Bytes)
	}
	_ = r.wireCSV.Write([]string{
		strconv.FormatInt(now.UnixNano(), 10),
		formatElapsedMS(now.Sub(r.start)),
		r.role,
		"wire",
		ev.Direction,
		strconv.Itoa(ev.Bytes),
		ev.Op,
	})
}

func (r *resultRecorder) ResetStart() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.start = time.Now()
	r.firstEvent = time.Time{}
	r.lastEvent = time.Time{}
}

func (r *resultRecorder) AddError(err error) {
	if err == nil || err == io.EOF {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.errors = append(r.errors, err.Error())
}

func (r *resultRecorder) Close() error {
	r.mu.Lock()
	if r.appCSV != nil {
		r.appCSV.Flush()
	}
	if r.wireCSV != nil {
		r.wireCSV.Flush()
	}
	appErr := error(nil)
	wireErr := error(nil)
	if r.appCSV != nil {
		appErr = r.appCSV.Error()
	}
	if r.wireCSV != nil {
		wireErr = r.wireCSV.Error()
	}
	r.mu.Unlock()

	if r.appFile != nil {
		if err := r.appFile.Close(); appErr == nil {
			appErr = err
		}
	}
	if r.wireFile != nil {
		if err := r.wireFile.Close(); wireErr == nil {
			wireErr = err
		}
	}
	if appErr != nil {
		return appErr
	}
	return wireErr
}

func (r *resultRecorder) WriteSummary(input summaryInput) error {
	r.mu.Lock()
	if r.appCSV != nil {
		r.appCSV.Flush()
	}
	if r.wireCSV != nil {
		r.wireCSV.Flush()
	}
	now := time.Now()
	duration := now.Sub(r.start)
	eventDuration := duration
	if !r.firstEvent.IsZero() && !r.lastEvent.IsZero() && r.lastEvent.After(r.firstEvent) {
		eventDuration = r.lastEvent.Sub(r.firstEvent)
	}
	wireBytes := r.wireBytesRead + r.wireBytesWrite
	appBytes := r.appBytes
	errorsCopy := append([]string(nil), r.errors...)
	summary := map[string]interface{}{
		"role":               input.Role,
		"transport":          input.Transport,
		"out_dir":            input.OutDir,
		"state_dir":          input.StateDir,
		"listen":             input.ListenAddr,
		"addr":               input.Addr,
		"trace":              input.TracePath,
		"client_args":        input.ClientArgsPath,
		"trace_count":        input.TraceCount,
		"started_at":         r.start.Format(time.RFC3339Nano),
		"finished_at":        now.Format(time.RFC3339Nano),
		"duration_ms":        duration.Milliseconds(),
		"event_duration_ms":  eventDuration.Milliseconds(),
		"connection_success": input.ConnectionSuccess,
		"app_events":         r.appEvents,
		"app_bytes":          appBytes,
		"wire_events":        r.wireEvents,
		"wire_bytes":         wireBytes,
		"wire_bytes_read":    r.wireBytesRead,
		"wire_bytes_write":   r.wireBytesWrite,
		"errors":             errorsCopy,
	}
	if appBytes > 0 {
		summary["wire_per_app_byte"] = float64(wireBytes) / float64(appBytes)
	}
	if duration > 0 {
		summary["app_goodput_Bps"] = float64(appBytes) / duration.Seconds()
		summary["wire_throughput_Bps"] = float64(wireBytes) / duration.Seconds()
	}
	if input.Front != nil {
		summary["front"] = input.Front
	}
	r.mu.Unlock()

	encoded, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return err
	}
	return ioutil.WriteFile(filepath.Join(r.outDir, "summary.json"), append(encoded, '\n'), 0600)
}

func (r *resultRecorder) markEventLocked(t time.Time) {
	if r.firstEvent.IsZero() {
		r.firstEvent = t
	}
	r.lastEvent = t
}

func formatElapsedMS(d time.Duration) string {
	return fmt.Sprintf("%.3f", float64(d)/float64(time.Millisecond))
}
