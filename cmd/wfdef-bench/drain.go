package main

import (
	"io"
	"net"
	"strings"
)

func drainTransportReads(conn net.Conn, rec *resultRecorder) <-chan error {
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 64*1024)
		eventIndex := 0
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				rec.RecordApp(appEvent{
					Direction:  "s2c",
					EventIndex: eventIndex,
					Size:       n,
					Note:       "drain",
				})
				eventIndex++
			}
			if err != nil {
				done <- err
				return
			}
		}
	}()
	return done
}

func isNormalCloseErr(err error) bool {
	if err == nil || err == io.EOF {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "use of closed network connection") ||
		strings.Contains(msg, "connection reset by peer") ||
		strings.Contains(msg, "broken pipe")
}
