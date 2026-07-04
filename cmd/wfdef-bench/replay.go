package main

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type traceEvent struct {
	TraceID    flexString `json:"trace_id"`
	Label      flexString `json:"label"`
	EventIndex int        `json:"event_index"`
	TimeMS     int64      `json:"time_ms"`
	Direction  string     `json:"direction"`
	Size       int        `json:"size"`
}

type traceReplay struct {
	ID     string
	Label  string
	Events []traceEvent
}

type replayReader struct {
	traces   []traceReplay
	traceGap time.Duration
	linger   time.Duration
	rec      *resultRecorder

	traceIdx int
	eventIdx int
	offset   int
	prevMS   int64
	pending  []byte
	done     bool
}

type flexString string

func (s *flexString) UnmarshalJSON(raw []byte) error {
	var v interface{}
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	switch t := v.(type) {
	case string:
		*s = flexString(t)
	case float64:
		*s = flexString(strconv.FormatFloat(t, 'f', -1, 64))
	case bool:
		*s = flexString(strconv.FormatBool(t))
	case nil:
		*s = ""
	default:
		*s = flexString(fmt.Sprint(t))
	}
	return nil
}

func loadTraceFile(path, replayDirection string) ([]traceReplay, error) {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".csv" {
		return loadTraceCSV(path, replayDirection)
	}
	return loadTraceJSONL(path, replayDirection)
}

func loadTraceJSONL(path, replayDirection string) ([]traceReplay, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var traces []traceReplay
	traceIndex := make(map[string]int)
	scanner := bufio.NewScanner(f)
	buf := make([]byte, 1024*1024)
	scanner.Buffer(buf, 64*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ev traceEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			return nil, fmt.Errorf("%s:%d: %v", path, lineNo, err)
		}
		if ev.Direction != replayDirection {
			continue
		}
		if ev.Size <= 0 {
			continue
		}
		addTraceEvent(&traces, traceIndex, ev)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return traces, nil
}

func loadTraceCSV(path, replayDirection string) ([]traceReplay, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil {
		return nil, err
	}
	col := map[string]int{}
	for i, name := range header {
		col[strings.TrimSpace(name)] = i
	}
	required := []string{"trace_id", "label", "event_index", "time_ms", "direction", "size"}
	for _, name := range required {
		if _, ok := col[name]; !ok {
			return nil, fmt.Errorf("%s: missing CSV column %q", path, name)
		}
	}

	var traces []traceReplay
	traceIndex := make(map[string]int)
	lineNo := 1
	for {
		row, err := r.Read()
		lineNo++
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %v", path, lineNo, err)
		}
		ev, err := csvRowEvent(row, col)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %v", path, lineNo, err)
		}
		if ev.Direction != replayDirection {
			continue
		}
		if ev.Size <= 0 {
			continue
		}
		addTraceEvent(&traces, traceIndex, ev)
	}
	return traces, nil
}

func csvRowEvent(row []string, col map[string]int) (traceEvent, error) {
	get := func(name string) string {
		i := col[name]
		if i >= len(row) {
			return ""
		}
		return strings.TrimSpace(row[i])
	}
	eventIndex, err := strconv.Atoi(get("event_index"))
	if err != nil {
		return traceEvent{}, fmt.Errorf("bad event_index: %v", err)
	}
	timeMS, err := strconv.ParseInt(get("time_ms"), 10, 64)
	if err != nil {
		return traceEvent{}, fmt.Errorf("bad time_ms: %v", err)
	}
	size, err := strconv.Atoi(get("size"))
	if err != nil {
		return traceEvent{}, fmt.Errorf("bad size: %v", err)
	}
	return traceEvent{
		TraceID:    flexString(get("trace_id")),
		Label:      flexString(get("label")),
		EventIndex: eventIndex,
		TimeMS:     timeMS,
		Direction:  get("direction"),
		Size:       size,
	}, nil
}

func addTraceEvent(traces *[]traceReplay, traceIndex map[string]int, ev traceEvent) {
	key := string(ev.TraceID)
	if key == "" {
		key = "0"
		ev.TraceID = flexString(key)
	}
	idx, ok := traceIndex[key]
	if !ok {
		idx = len(*traces)
		traceIndex[key] = idx
		*traces = append(*traces, traceReplay{ID: string(ev.TraceID), Label: string(ev.Label)})
	}
	(*traces)[idx].Events = append((*traces)[idx].Events, ev)
}

func newReplayReader(traces []traceReplay, traceGap, linger time.Duration, rec *resultRecorder) *replayReader {
	return &replayReader{
		traces:   traces,
		traceGap: traceGap,
		linger:   linger,
		rec:      rec,
	}
}

func (r *replayReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}

	for len(r.pending) == 0 {
		if r.traceIdx >= len(r.traces) {
			if r.linger > 0 {
				time.Sleep(r.linger)
			}
			r.done = true
			return 0, io.EOF
		}
		trace := r.traces[r.traceIdx]
		if r.eventIdx >= len(trace.Events) {
			r.traceIdx++
			r.eventIdx = 0
			r.prevMS = 0
			if r.traceIdx < len(r.traces) && r.traceGap > 0 {
				time.Sleep(r.traceGap)
			}
			continue
		}

		ev := trace.Events[r.eventIdx]
		delayMS := ev.TimeMS - r.prevMS
		if r.eventIdx == 0 {
			delayMS = ev.TimeMS
		}
		if delayMS > 0 {
			time.Sleep(time.Duration(delayMS) * time.Millisecond)
		}
		r.prevMS = ev.TimeMS
		r.eventIdx++

		r.pending = make([]byte, ev.Size)
		r.offset = 0
		r.rec.RecordApp(appEvent{
			Direction:  ev.Direction,
			TraceID:    string(ev.TraceID),
			Label:      string(ev.Label),
			EventIndex: ev.EventIndex,
			TimeMS:     ev.TimeMS,
			Size:       ev.Size,
			Note:       "replay",
		})
	}

	n := copy(p, r.pending[r.offset:])
	r.offset += n
	if r.offset >= len(r.pending) {
		r.pending = nil
		r.offset = 0
	}
	return n, nil
}
