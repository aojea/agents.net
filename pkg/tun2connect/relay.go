package tun2connect

import (
	"io"
	"sync"
	"time"
)

// time0 clears a net.Conn deadline.
var time0 time.Time

type closeWriter interface{ CloseWrite() error }

var relayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 256*1024)
		return &b
	},
}

// relay copies both directions until each side has seen EOF,
// propagating half-close where the conn supports it.
func relay(a, b io.ReadWriteCloser) {
	var wg sync.WaitGroup
	cp := func(dst, src io.ReadWriteCloser) {
		defer wg.Done()
		bp := relayBufPool.Get().(*[]byte)
		_, _ = io.CopyBuffer(dst, src, *bp)
		relayBufPool.Put(bp)
		if cw, ok := dst.(closeWriter); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
			src.Close()
		}
	}
	wg.Add(2)
	go cp(a, b)
	cp(b, a)
	wg.Wait()
	a.Close()
	b.Close()
}
