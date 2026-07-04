package main

import (
	"io"
	"sync"
)

type closeableBlockReader struct {
	closed chan struct{}
	once   sync.Once
}

func newCloseableBlockReader() *closeableBlockReader {
	return &closeableBlockReader{closed: make(chan struct{})}
}

func (r *closeableBlockReader) Read(p []byte) (int, error) {
	<-r.closed
	return 0, io.EOF
}

func (r *closeableBlockReader) Close() {
	r.once.Do(func() {
		close(r.closed)
	})
}
