package tun2connect

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestCapsuleRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	s := NewCapsuleStream(&buf)
	// Sizes chosen to cross the 1/2/4-byte varint boundaries.
	for _, n := range []int{0, 1, 62, 63, 1000, 16382, 16383, 65000} {
		payload := bytes.Repeat([]byte{0xab}, n)
		if err := s.WriteDatagram(payload); err != nil {
			t.Fatalf("write %d bytes: %v", n, err)
		}
		got, err := s.ReadDatagram()
		if err != nil {
			t.Fatalf("read %d bytes: %v", n, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("roundtrip of %d bytes corrupted (got %d)", n, len(got))
		}
	}
}

func TestCapsuleSkipsUnknownTypesAndContexts(t *testing.T) {
	var buf bytes.Buffer
	// An unknown capsule type, then a datagram with non-zero context,
	// then a real one: readers MUST skip the first two (RFC 9297).
	raw := appendVarint(nil, 0x17)
	raw = appendVarint(raw, 3)
	raw = append(raw, "junk"[:3]...)
	buf.Write(raw)
	weird := appendVarint(nil, capsuleTypeDatagram)
	weird = appendVarint(weird, 3)
	weird = appendVarint(weird, 5) // context ID 5: not ours
	weird = append(weird, 0xff, 0xff)
	buf.Write(weird)
	s := NewCapsuleStream(&buf)
	if err := s.WriteDatagram([]byte("real")); err != nil {
		t.Fatal(err)
	}
	got, err := s.ReadDatagram()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "real" {
		t.Fatalf("got %q, want %q", got, "real")
	}
}

func TestCapsuleRejectsOversizedLength(t *testing.T) {
	var buf bytes.Buffer
	raw := appendVarint(nil, capsuleTypeDatagram)
	raw = appendVarint(raw, 1<<20)
	buf.Write(raw)
	s := NewCapsuleStream(&buf)
	if _, err := s.ReadDatagram(); err == nil {
		t.Fatal("oversized capsule length must be rejected")
	}
}

func TestCapsuleRejectsTooManySkippedCapsules(t *testing.T) {
	t.Run("unknown capsule types", func(t *testing.T) {
		var buf bytes.Buffer
		for range maxSkippedCapsules + 1 {
			raw := appendVarint(nil, 0x17)
			raw = appendVarint(raw, 1)
			raw = append(raw, 0xaa)
			buf.Write(raw)
		}
		s := NewCapsuleStream(&buf)
		if err := s.WriteDatagram([]byte("never-reached")); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ReadDatagram(); !errors.Is(err, errTooManySkippedCapsules) {
			t.Fatalf("ReadDatagram err = %v, want errTooManySkippedCapsules", err)
		}
	})

	t.Run("non-zero datagram context IDs", func(t *testing.T) {
		var buf bytes.Buffer
		for range maxSkippedCapsules + 1 {
			raw := appendVarint(nil, capsuleTypeDatagram)
			raw = appendVarint(raw, 2)
			raw = appendVarint(raw, 7)
			raw = append(raw, 0xff)
			buf.Write(raw)
		}
		s := NewCapsuleStream(&buf)
		if err := s.WriteDatagram([]byte("never-reached")); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ReadDatagram(); !errors.Is(err, errTooManySkippedCapsules) {
			t.Fatalf("ReadDatagram err = %v, want errTooManySkippedCapsules", err)
		}
	})
}

func TestCapsuleDiscardSkipsLargeUnknownCapsules(t *testing.T) {
	var buf bytes.Buffer
	const skipCount = 16
	const skipSize = 32768
	zeros := make([]byte, skipSize)
	for range skipCount {
		hdr := appendVarint(nil, 0x29)
		hdr = appendVarint(hdr, skipSize)
		buf.Write(hdr)
		buf.Write(zeros)
	}
	s := NewCapsuleStream(&buf)
	if err := s.WriteDatagram([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	got, err := s.ReadDatagram()
	if err != nil {
		t.Fatalf("ReadDatagram: %v", err)
	}
	if string(got) != "ok" {
		t.Fatalf("got %q, want ok", got)
	}
}

// FuzzReadDatagram feeds arbitrary bytes to the capsule reader, which the
// boundary runs on guest-controlled input. It must never panic, and every
// datagram it returns must fit the declared bound.
func FuzzReadDatagram(f *testing.F) {
	var seed bytes.Buffer
	s := NewCapsuleStream(&seed)
	s.WriteDatagram([]byte("seed"))
	s.WriteDatagram(bytes.Repeat([]byte{1}, 65000))
	f.Add(seed.Bytes())
	f.Add(appendVarint(appendVarint(nil, capsuleTypeDatagram), 1<<20))
	f.Add(appendVarint(appendVarint(nil, 0x17), 3))
	f.Add([]byte{0xc0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		s := NewCapsuleStream(struct {
			io.Reader
			io.Writer
		}{bytes.NewReader(data), io.Discard})
		for {
			payload, err := s.ReadDatagram()
			if err != nil {
				return
			}
			if len(payload) > maxCapsulePayload {
				t.Fatalf("datagram of %d bytes exceeds the bound", len(payload))
			}
		}
	})
}
