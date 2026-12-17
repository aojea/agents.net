package tun2connect

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

// HTTP capsule types (RFC 9297): DATAGRAM carries one HTTP Datagram,
// whose payload for connect-udp is a context ID (0) plus the UDP
// payload (RFC 9298 section 5).
const capsuleTypeDatagram = 0x00

// maxCapsulePayload bounds a peer's declared capsule length so a
// malicious boundary cannot make us allocate unbounded memory.
const (
	maxCapsulePayload  = 1 << 16
	maxSkippedCapsules = 1024
)

var errTooManySkippedCapsules = errors.New("tun2connect: exceeded maximum consecutive skipped capsules")

// varints are QUIC variable-length integers (RFC 9000 section 16).

func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return binary.BigEndian.AppendUint16(b, uint16(v)|0x4000)
	case v < 1<<30:
		return binary.BigEndian.AppendUint32(b, uint32(v)|0x8000_0000)
	case v < 1<<62:
		return binary.BigEndian.AppendUint64(b, v|0xc000_0000_0000_0000)
	default:
		panic("varint overflow")
	}
}

func readVarint(r io.ByteReader) (uint64, error) {
	b0, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	v := uint64(b0 & 0x3f)
	for i := 1; i < 1<<(b0>>6); i++ {
		b, err := r.ReadByte()
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return 0, err
		}
		v = v<<8 | uint64(b)
	}
	return v, nil
}

// CapsuleStream frames HTTP Datagrams on a reliable stream, the form
// connect-udp takes when the transport is not QUIC -- e.g. HTTP/1.1
// over a Unix socket or vsock. It is exported so boundary (server)
// implementations can reuse the same codec.
type CapsuleStream struct {
	wmu  sync.Mutex
	w    io.Writer
	wbuf []byte
	r    *bufio.Reader
}

func NewCapsuleStream(rw io.ReadWriter) *CapsuleStream {
	return &CapsuleStream{w: rw, r: bufio.NewReader(rw)}
}

func readVarintBounded(r io.ByteReader, limit uint64) (val uint64, consumed uint64, err error) {
	if limit == 0 {
		return 0, 0, errors.New("tun2connect: malformed DATAGRAM capsule")
	}
	b0, err := r.ReadByte()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return 0, 0, io.ErrUnexpectedEOF
		}
		return 0, 0, err
	}
	width := uint64(1) << (b0 >> 6)
	if width > limit {
		return 0, 0, errors.New("tun2connect: malformed DATAGRAM capsule")
	}
	v := uint64(b0 & 0x3f)
	for i := uint64(1); i < width; i++ {
		b, err := r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return 0, 0, io.ErrUnexpectedEOF
			}
			return 0, 0, err
		}
		v = v<<8 | uint64(b)
	}
	return v, width, nil
}

// WriteDatagram sends one UDP payload as a DATAGRAM capsule with
// context ID 0. Safe for concurrent writers.
func (s *CapsuleStream) WriteDatagram(p []byte) error {
	if uint64(len(p))+1 > maxCapsulePayload {
		return fmt.Errorf("tun2connect: datagram of %d bytes exceeds limit", len(p))
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	need := len(p) + 8
	if cap(s.wbuf) < need {
		s.wbuf = make([]byte, 0, max(need, 2048))
	}
	buf := s.wbuf[:0]
	buf = appendVarint(buf, capsuleTypeDatagram)
	buf = appendVarint(buf, uint64(len(p))+1) // +1: the context ID below
	buf = appendVarint(buf, 0)
	buf = append(buf, p...)
	s.wbuf = buf
	_, err := s.w.Write(buf)
	return err
}

// ReadDatagram returns the next UDP payload, skipping capsule types and
// datagram contexts it does not understand, as RFC 9297 requires.
func (s *CapsuleStream) ReadDatagram() ([]byte, error) {
	skipped := 0
	for {
		ctype, err := readVarint(s.r)
		if err != nil {
			return nil, err
		}
		clen, err := readVarint(s.r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		if clen > maxCapsulePayload {
			return nil, fmt.Errorf("tun2connect: capsule of %d bytes exceeds limit", clen)
		}
		if ctype != capsuleTypeDatagram {
			skipped++
			if skipped > maxSkippedCapsules {
				return nil, errTooManySkippedCapsules
			}
			if _, err := io.CopyN(io.Discard, s.r, int64(clen)); err != nil {
				if errors.Is(err, io.EOF) {
					return nil, io.ErrUnexpectedEOF
				}
				return nil, err
			}
			continue
		}
		if clen == 0 {
			return nil, errors.New("tun2connect: malformed DATAGRAM capsule")
		}
		ctxID, consumed, err := readVarintBounded(s.r, clen)
		if err != nil {
			return nil, err
		}
		rem := clen - consumed
		if ctxID != 0 {
			skipped++
			if skipped > maxSkippedCapsules {
				return nil, errTooManySkippedCapsules
			}
			if _, err := io.CopyN(io.Discard, s.r, int64(rem)); err != nil {
				if errors.Is(err, io.EOF) {
					return nil, io.ErrUnexpectedEOF
				}
				return nil, err
			}
			continue
		}
		payload := make([]byte, rem)
		if _, err := io.ReadFull(s.r, payload); err != nil {
			if errors.Is(err, io.EOF) {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		return payload, nil
	}
}
