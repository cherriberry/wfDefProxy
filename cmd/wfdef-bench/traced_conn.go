package main

import (
	"net"
)

type tracedConn struct {
	net.Conn
	role string
	rec  *resultRecorder
}

func newTracedConn(conn net.Conn, role string, rec *resultRecorder) net.Conn {
	return &tracedConn{Conn: conn, role: role, rec: rec}
}

func (c *tracedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.rec.RecordWire(wireEvent{
			Direction: "read",
			Bytes:     n,
			Op:        "tcp_read",
		})
	}
	return n, err
}

func (c *tracedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.rec.RecordWire(wireEvent{
			Direction: "write",
			Bytes:     n,
			Op:        "tcp_write",
		})
	}
	return n, err
}
