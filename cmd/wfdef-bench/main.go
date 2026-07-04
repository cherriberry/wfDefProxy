package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/ioutil"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	pt "git.torproject.org/pluggable-transports/goptlib.git"
	"github.com/websitefingerprinting/wfdef.git/common/log"
	"github.com/websitefingerprinting/wfdef.git/transports"
	"github.com/websitefingerprinting/wfdef.git/transports/base"
)

const (
	defaultListen = ":34000"

	roleSend = "send"
	roleRecv = "recv"

	transportNull  = "null"
	transportFront = "front"
)

type frontParams struct {
	WMin    float64 `json:"w_min"`
	WMax    float64 `json:"w_max"`
	NClient int     `json:"n_client"`
	NServer int     `json:"n_server"`
}

type commonConfig struct {
	Role      string
	Transport string
	OutDir    string
	StateDir  string
	LogLevel  string
}

type sendConfig struct {
	commonConfig
	Addr           string
	TracePath      string
	ClientArgsPath string
	ReplayDir      string
	TraceGap       time.Duration
	Linger         time.Duration
	DialTimeout    time.Duration
}

type recvConfig struct {
	commonConfig
	ListenAddr string
	Front      frontParams
}

type clientArgsFile struct {
	Transport string              `json:"transport"`
	Args      map[string][]string `json:"args"`
}

func main() {
	if err := run(os.Args); err != nil {
		fmt.Fprintf(os.Stderr, "wfdef-bench: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 2 {
		usage()
		return fmt.Errorf("missing subcommand")
	}

	switch args[1] {
	case roleRecv:
		cfg, err := parseRecvFlags(args[2:])
		if err != nil {
			return err
		}
		return runRecv(cfg)
	case roleSend:
		cfg, err := parseSendFlags(args[2:])
		if err != nil {
			return err
		}
		return runSend(cfg)
	case "-h", "--help", "help":
		usage()
		return nil
	default:
		usage()
		return fmt.Errorf("unknown subcommand %q", args[1])
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `Usage:
  wfdef-bench recv --transport null|front [--listen :34000] [--out DIR]
  wfdef-bench send --transport null|front --addr HOST:34000 --trace TRACE.jsonl [--client-args client_args.json]

The harness calls the WFDefProxy transport factories directly. It does not
start tor or obfs4proxy.
`)
}

func parseRecvFlags(args []string) (recvConfig, error) {
	fs := flag.NewFlagSet("recv", flag.ExitOnError)
	var cfg recvConfig
	cfg.Role = roleRecv
	cfg.Transport = transportNull
	cfg.ListenAddr = defaultListen
	cfg.LogLevel = "DEBUG"
	cfg.Front = defaultFrontParams()

	fs.StringVar(&cfg.Transport, "transport", cfg.Transport, "transport: null or front")
	fs.StringVar(&cfg.ListenAddr, "listen", cfg.ListenAddr, "TCP listen address")
	fs.StringVar(&cfg.OutDir, "out", "", "output directory")
	fs.StringVar(&cfg.StateDir, "state-dir", "", "transport state directory")
	fs.StringVar(&cfg.LogLevel, "log-level", cfg.LogLevel, "WFDefProxy log level")
	fs.Float64Var(&cfg.Front.WMin, "w-min", cfg.Front.WMin, "FRONT minimum Weibull window in seconds")
	fs.Float64Var(&cfg.Front.WMax, "w-max", cfg.Front.WMax, "FRONT maximum Weibull window in seconds")
	fs.IntVar(&cfg.Front.NClient, "n-client", cfg.Front.NClient, "FRONT maximum client dummy packets")
	fs.IntVar(&cfg.Front.NServer, "n-server", cfg.Front.NServer, "FRONT maximum server dummy packets")
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	if err := normalizeCommon(&cfg.commonConfig); err != nil {
		return cfg, err
	}
	if cfg.ListenAddr == "" {
		return cfg, fmt.Errorf("--listen is required")
	}
	return cfg, nil
}

func parseSendFlags(args []string) (sendConfig, error) {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	var cfg sendConfig
	cfg.Role = roleSend
	cfg.Transport = transportNull
	cfg.LogLevel = "DEBUG"
	cfg.ReplayDir = "c2s"
	cfg.TraceGap = time.Second
	cfg.Linger = 2 * time.Second
	cfg.DialTimeout = 30 * time.Second

	fs.StringVar(&cfg.Transport, "transport", cfg.Transport, "transport: null or front")
	fs.StringVar(&cfg.Addr, "addr", "", "remote B-side address")
	fs.StringVar(&cfg.TracePath, "trace", "", "converted trace file, JSONL or CSV")
	fs.StringVar(&cfg.ClientArgsPath, "client-args", "", "client args JSON produced by recv")
	fs.StringVar(&cfg.OutDir, "out", "", "output directory")
	fs.StringVar(&cfg.StateDir, "state-dir", "", "transport state directory")
	fs.StringVar(&cfg.LogLevel, "log-level", cfg.LogLevel, "WFDefProxy log level")
	fs.StringVar(&cfg.ReplayDir, "replay-direction", cfg.ReplayDir, "trace direction to replay; first version supports c2s")
	fs.DurationVar(&cfg.TraceGap, "trace-gap", cfg.TraceGap, "pause between traces in one file")
	fs.DurationVar(&cfg.Linger, "linger", cfg.Linger, "pause after the final trace before closing the transport")
	fs.DurationVar(&cfg.DialTimeout, "dial-timeout", cfg.DialTimeout, "TCP dial timeout")
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	if err := normalizeCommon(&cfg.commonConfig); err != nil {
		return cfg, err
	}
	if cfg.Addr == "" {
		return cfg, fmt.Errorf("--addr is required")
	}
	if cfg.TracePath == "" {
		return cfg, fmt.Errorf("--trace is required")
	}
	if cfg.ReplayDir != "c2s" {
		return cfg, fmt.Errorf("only --replay-direction c2s is supported in this harness version")
	}
	if cfg.Transport == transportFront && cfg.ClientArgsPath == "" {
		return cfg, fmt.Errorf("--client-args is required for front")
	}
	return cfg, nil
}

func normalizeCommon(cfg *commonConfig) error {
	if cfg.Transport != transportNull && cfg.Transport != transportFront {
		return fmt.Errorf("unsupported transport %q; expected null or front", cfg.Transport)
	}
	if cfg.OutDir == "" {
		runID := fmt.Sprintf("%s_%s_%s", cfg.Transport, cfg.Role, time.Now().Format("20060102T150405"))
		cfg.OutDir = filepath.Join("run-harness", "results", runID)
	}
	if cfg.StateDir == "" {
		role := "client"
		if cfg.Role == roleRecv {
			role = "server"
		}
		cfg.StateDir = filepath.Join("run-harness", "state", cfg.Transport, role)
	}
	return nil
}

func runRecv(cfg recvConfig) (retErr error) {
	rec, err := newResultRecorder(cfg.OutDir, cfg.Role, cfg.Transport)
	if err != nil {
		return err
	}
	defer func() {
		if err := rec.Close(); retErr == nil && err != nil {
			retErr = err
		}
	}()
	if err := initWFDefLog(cfg.OutDir, cfg.LogLevel); err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.StateDir, 0700); err != nil {
		return err
	}

	tr, err := getTransport(cfg.Transport)
	if err != nil {
		return err
	}
	serverArgs := serverArgsFor(cfg.Transport, cfg.Front)
	sf, err := tr.ServerFactory(cfg.StateDir, &serverArgs)
	if err != nil {
		rec.AddError(err)
		writeSummaryIgnoreError(rec, cfg, nil, false)
		return err
	}
	clientArgs := clientArgsFor(cfg.Transport, sf, cfg.Front)
	clientArgsPath := filepath.Join(cfg.OutDir, "client_args.json")
	if err := saveClientArgs(clientArgsPath, cfg.Transport, clientArgs); err != nil {
		rec.AddError(err)
		writeSummaryIgnoreError(rec, cfg, nil, false)
		return err
	}
	_ = saveClientArgs(filepath.Join(cfg.StateDir, "client_args.json"), cfg.Transport, clientArgs)

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		rec.AddError(err)
		writeSummaryIgnoreError(rec, cfg, map[string]interface{}{"client_args": clientArgsPath}, false)
		return err
	}
	defer ln.Close()

	rawConn, err := ln.Accept()
	if err != nil {
		rec.AddError(err)
		writeSummaryIgnoreError(rec, cfg, map[string]interface{}{"client_args": clientArgsPath}, false)
		return err
	}
	rec.ResetStart()
	traced := newTracedConn(rawConn, cfg.Role, rec)
	defer traced.Close()

	conn, err := sf.WrapConn(traced)
	if err != nil {
		rec.AddError(err)
		writeSummaryIgnoreError(rec, cfg, map[string]interface{}{"client_args": clientArgsPath}, false)
		return err
	}
	defer conn.Close()

	var pump *closeableBlockReader
	var pumpDone chan error
	if cfg.Transport == transportFront {
		readerFrom, ok := conn.(io.ReaderFrom)
		if !ok {
			err := fmt.Errorf("front server connection does not implement io.ReaderFrom")
			rec.AddError(err)
			writeSummaryIgnoreError(rec, cfg, map[string]interface{}{"client_args": clientArgsPath}, false)
			return err
		}
		pump = newCloseableBlockReader()
		pumpDone = make(chan error, 1)
		go func() {
			_, err := readerFrom.ReadFrom(pump)
			pumpDone <- err
		}()
	}

	readErr := receiveAndDiscard(conn, rec)
	if pump != nil {
		pump.Close()
		select {
		case pumpErr := <-pumpDone:
			if !isNormalCloseErr(pumpErr) {
				rec.AddError(pumpErr)
			}
		case <-time.After(2 * time.Second):
			rec.AddError(fmt.Errorf("front server ReadFrom pump did not stop within timeout"))
		}
	}
	success := isNormalCloseErr(readErr)
	if !isNormalCloseErr(readErr) {
		rec.AddError(readErr)
	}

	var frontSummary *frontParams
	if cfg.Transport == transportFront {
		frontSummary = &cfg.Front
	}
	return rec.WriteSummary(summaryInput{
		Role:              cfg.Role,
		Transport:         cfg.Transport,
		OutDir:            cfg.OutDir,
		StateDir:          cfg.StateDir,
		ListenAddr:        cfg.ListenAddr,
		ClientArgsPath:    clientArgsPath,
		ConnectionSuccess: success,
		Front:             frontSummary,
	})
}

func runSend(cfg sendConfig) (retErr error) {
	rec, err := newResultRecorder(cfg.OutDir, cfg.Role, cfg.Transport)
	if err != nil {
		return err
	}
	defer func() {
		if err := rec.Close(); retErr == nil && err != nil {
			retErr = err
		}
	}()
	if err := initWFDefLog(cfg.OutDir, cfg.LogLevel); err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.StateDir, 0700); err != nil {
		return err
	}

	traces, err := loadTraceFile(cfg.TracePath, cfg.ReplayDir)
	if err != nil {
		rec.AddError(err)
		writeSummaryIgnoreError(rec, cfg, nil, false)
		return err
	}
	if len(traces) == 0 {
		err := fmt.Errorf("trace file has no %s events to replay", cfg.ReplayDir)
		rec.AddError(err)
		writeSummaryIgnoreError(rec, cfg, nil, false)
		return err
	}

	tr, err := getTransport(cfg.Transport)
	if err != nil {
		rec.AddError(err)
		writeSummaryIgnoreError(rec, cfg, nil, false)
		return err
	}
	cf, err := tr.ClientFactory(cfg.StateDir)
	if err != nil {
		rec.AddError(err)
		writeSummaryIgnoreError(rec, cfg, nil, false)
		return err
	}

	var clientArgs pt.Args
	if cfg.ClientArgsPath != "" {
		clientArgs, err = loadClientArgs(cfg.ClientArgsPath)
		if err != nil {
			rec.AddError(err)
			writeSummaryIgnoreError(rec, cfg, nil, false)
			return err
		}
	} else {
		clientArgs = pt.Args{}
	}
	parsedArgs, err := cf.ParseArgs(&clientArgs)
	if err != nil {
		rec.AddError(err)
		writeSummaryIgnoreError(rec, cfg, nil, false)
		return err
	}

	dialer := net.Dialer{Timeout: cfg.DialTimeout}
	dialFn := func(network, address string) (net.Conn, error) {
		raw, err := dialer.Dial(network, address)
		if err != nil {
			return nil, err
		}
		return newTracedConn(raw, cfg.Role, rec), nil
	}
	conn, err := cf.Dial("tcp", cfg.Addr, base.DialFunc(dialFn), parsedArgs)
	if err != nil {
		rec.AddError(err)
		writeSummaryIgnoreError(rec, cfg, map[string]interface{}{"trace_count": len(traces)}, false)
		return err
	}
	defer conn.Close()

	drainDone := drainTransportReads(conn, rec)
	reader := newReplayReader(traces, cfg.TraceGap, cfg.Linger, rec)
	readerFrom, ok := conn.(io.ReaderFrom)
	if !ok {
		err := fmt.Errorf("transport connection does not implement io.ReaderFrom")
		rec.AddError(err)
		writeSummaryIgnoreError(rec, cfg, map[string]interface{}{"trace_count": len(traces)}, false)
		return err
	}
	_, copyErr := readerFrom.ReadFrom(reader)
	success := isNormalCloseErr(copyErr)
	if !isNormalCloseErr(copyErr) {
		rec.AddError(copyErr)
	}
	_ = conn.Close()
	select {
	case drainErr := <-drainDone:
		if !isNormalCloseErr(drainErr) {
			rec.AddError(drainErr)
			success = false
		}
	case <-time.After(2 * time.Second):
		rec.AddError(fmt.Errorf("transport read drain did not stop within timeout"))
		success = false
	}

	return rec.WriteSummary(summaryInput{
		Role:              cfg.Role,
		Transport:         cfg.Transport,
		OutDir:            cfg.OutDir,
		StateDir:          cfg.StateDir,
		Addr:              cfg.Addr,
		TracePath:         cfg.TracePath,
		ClientArgsPath:    cfg.ClientArgsPath,
		TraceCount:        len(traces),
		ConnectionSuccess: success,
	})
}

func receiveAndDiscard(conn net.Conn, rec *resultRecorder) error {
	buf := make([]byte, 64*1024)
	eventIndex := 0
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			rec.RecordApp(appEvent{
				Direction:  "c2s",
				TraceID:    "",
				Label:      "",
				EventIndex: eventIndex,
				Size:       n,
				Note:       "read",
			})
			eventIndex++
		}
		if err != nil {
			return err
		}
	}
}

func getTransport(name string) (base.Transport, error) {
	if len(transports.Transports()) == 0 {
		if err := transports.Init(); err != nil {
			return nil, err
		}
	}
	tr := transports.Get(name)
	if tr == nil {
		return nil, fmt.Errorf("transport %q is not registered", name)
	}
	return tr, nil
}

func defaultFrontParams() frontParams {
	return frontParams{
		WMin:    1,
		WMax:    13,
		NClient: 3000,
		NServer: 3000,
	}
}

func serverArgsFor(transport string, front frontParams) pt.Args {
	args := pt.Args{}
	if transport == transportFront {
		setArg(args, "w-min", strconv.FormatFloat(front.WMin, 'f', -1, 64))
		setArg(args, "w-max", strconv.FormatFloat(front.WMax, 'f', -1, 64))
		setArg(args, "n-client", strconv.Itoa(front.NClient))
		setArg(args, "n-server", strconv.Itoa(front.NServer))
	}
	return args
}

func clientArgsFor(transport string, sf base.ServerFactory, front frontParams) pt.Args {
	args := cloneArgs(sf.Args())
	if transport == transportFront {
		setArg(args, "w-min", strconv.FormatFloat(front.WMin, 'f', -1, 64))
		setArg(args, "w-max", strconv.FormatFloat(front.WMax, 'f', -1, 64))
		setArg(args, "n-client", strconv.Itoa(front.NClient))
		setArg(args, "n-server", strconv.Itoa(front.NServer))
	}
	return args
}

func cloneArgs(args *pt.Args) pt.Args {
	out := pt.Args{}
	if args == nil {
		return out
	}
	for key, vals := range *args {
		copied := make([]string, len(vals))
		copy(copied, vals)
		out[key] = copied
	}
	return out
}

func setArg(args pt.Args, key, value string) {
	args[key] = []string{value}
}

func saveClientArgs(path string, transport string, args pt.Args) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	wrapped := clientArgsFile{
		Transport: transport,
		Args:      map[string][]string(args),
	}
	encoded, err := json.MarshalIndent(wrapped, "", "  ")
	if err != nil {
		return err
	}
	return ioutil.WriteFile(path, append(encoded, '\n'), 0600)
}

func loadClientArgs(path string) (pt.Args, error) {
	raw, err := ioutil.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var wrapped clientArgsFile
	if err := json.Unmarshal(raw, &wrapped); err == nil && wrapped.Args != nil {
		return pt.Args(wrapped.Args), nil
	}
	var plain map[string][]string
	if err := json.Unmarshal(raw, &plain); err != nil {
		return nil, err
	}
	return pt.Args(plain), nil
}

func initWFDefLog(outDir, level string) error {
	if err := os.MkdirAll(outDir, 0700); err != nil {
		return err
	}
	logPath := filepath.Join(outDir, "wfdef.log")
	_ = os.Remove(logPath)
	if err := log.SetLogLevel(level); err != nil {
		return err
	}
	return log.Init(true, logPath, true)
}

func writeSummaryIgnoreError(rec *resultRecorder, cfg interface{}, extra map[string]interface{}, success bool) {
	input := summaryInput{ConnectionSuccess: success}
	switch c := cfg.(type) {
	case recvConfig:
		input.Role = c.Role
		input.Transport = c.Transport
		input.OutDir = c.OutDir
		input.StateDir = c.StateDir
		input.ListenAddr = c.ListenAddr
		input.Front = &c.Front
	case sendConfig:
		input.Role = c.Role
		input.Transport = c.Transport
		input.OutDir = c.OutDir
		input.StateDir = c.StateDir
		input.Addr = c.Addr
		input.TracePath = c.TracePath
		input.ClientArgsPath = c.ClientArgsPath
	}
	if extra != nil {
		if v, ok := extra["trace_count"].(int); ok {
			input.TraceCount = v
		}
		if v, ok := extra["client_args"].(string); ok {
			input.ClientArgsPath = v
		}
	}
	_ = rec.WriteSummary(input)
}
