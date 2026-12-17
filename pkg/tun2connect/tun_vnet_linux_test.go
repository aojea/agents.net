//go:build linux

package tun2connect

import (
	"encoding/binary"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestEncodeVirtioNetHdr(t *testing.T) {
	t.Run("non-GSO packet produces zero header", func(t *testing.T) {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			ReserveHeaderBytes: 40,
			Payload:            buffer.MakeWithData([]byte("hello")),
		})
		defer pkt.DecRef()
		pkt.TransportHeader().Push(20)
		pkt.NetworkHeader().Push(20)

		got := encodeVirtioNetHdr(pkt)
		if got != [virtioNetHdrSize]byte{} {
			t.Fatalf("got %x, want all zeros", got)
		}
	})

	t.Run("IPv4 single-MSS NeedsCsum has L3 csum_start without Ethernet offset", func(t *testing.T) {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			ReserveHeaderBytes: 52,
			Payload:            buffer.MakeWithData(make([]byte, 500)),
		})
		defer pkt.DecRef()
		pkt.TransportHeader().Push(32)
		pkt.NetworkHeader().Push(20)
		pkt.GSOOptions = stack.GSO{
			Type:       stack.GSOTCPv4,
			NeedsCsum:  true,
			L3HdrLen:   20,
			CsumOffset: header.TCPChecksumOffset,
			MSS:        1448,
		}

		got := encodeVirtioNetHdr(pkt)
		if got[0] != virtioNetHdrFlagNeedsCsum {
			t.Fatalf("flags = %d, want %d", got[0], virtioNetHdrFlagNeedsCsum)
		}
		if got[1] != 0 {
			t.Fatalf("gso_type = %d, want 0 (single MSS)", got[1])
		}
		if hdrLen := binary.LittleEndian.Uint16(got[2:4]); hdrLen != 52 {
			t.Fatalf("hdr_len = %d, want 52", hdrLen)
		}
		if gsoSize := binary.LittleEndian.Uint16(got[4:6]); gsoSize != 0 {
			t.Fatalf("gso_size = %d, want 0", gsoSize)
		}
		if csumStart := binary.LittleEndian.Uint16(got[6:8]); csumStart != 20 {
			t.Fatalf("csum_start = %d, want 20 (no Ethernet offset)", csumStart)
		}
		if csumOff := binary.LittleEndian.Uint16(got[8:10]); csumOff != header.TCPChecksumOffset {
			t.Fatalf("csum_offset = %d, want %d", csumOff, header.TCPChecksumOffset)
		}
	})

	t.Run("IPv4 multi-MSS sets TCPV4 GSO", func(t *testing.T) {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			ReserveHeaderBytes: 40,
			Payload:            buffer.MakeWithData(make([]byte, 16384)),
		})
		defer pkt.DecRef()
		pkt.TransportHeader().Push(20)
		pkt.NetworkHeader().Push(20)
		pkt.GSOOptions = stack.GSO{
			Type:       stack.GSOTCPv4,
			NeedsCsum:  true,
			L3HdrLen:   20,
			CsumOffset: header.TCPChecksumOffset,
			MSS:        1460,
		}

		got := encodeVirtioNetHdr(pkt)
		if got[0] != virtioNetHdrFlagNeedsCsum || got[1] != virtioNetHdrGSOTCPv4 {
			t.Fatalf("flags=%d gso_type=%d, want %d/%d", got[0], got[1], virtioNetHdrFlagNeedsCsum, virtioNetHdrGSOTCPv4)
		}
		if gsoSize := binary.LittleEndian.Uint16(got[4:6]); gsoSize != 1460 {
			t.Fatalf("gso_size = %d, want 1460", gsoSize)
		}
		if csumStart := binary.LittleEndian.Uint16(got[6:8]); csumStart != 20 {
			t.Fatalf("csum_start = %d, want 20", csumStart)
		}
	})

	t.Run("IPv6 multi-MSS sets TCPV6 GSO and csum_start=40", func(t *testing.T) {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			ReserveHeaderBytes: 72,
			Payload:            buffer.MakeWithData(make([]byte, 16384)),
		})
		defer pkt.DecRef()
		pkt.TransportHeader().Push(32)
		pkt.NetworkHeader().Push(40)
		pkt.GSOOptions = stack.GSO{
			Type:       stack.GSOTCPv6,
			NeedsCsum:  true,
			L3HdrLen:   40,
			CsumOffset: header.TCPChecksumOffset,
			MSS:        1428,
		}

		got := encodeVirtioNetHdr(pkt)
		if got[0] != virtioNetHdrFlagNeedsCsum || got[1] != virtioNetHdrGSOTCPv6 {
			t.Fatalf("flags=%d gso_type=%d, want %d/%d", got[0], got[1], virtioNetHdrFlagNeedsCsum, virtioNetHdrGSOTCPv6)
		}
		if hdrLen := binary.LittleEndian.Uint16(got[2:4]); hdrLen != 72 {
			t.Fatalf("hdr_len = %d, want 72", hdrLen)
		}
		if gsoSize := binary.LittleEndian.Uint16(got[4:6]); gsoSize != 1428 {
			t.Fatalf("gso_size = %d, want 1428", gsoSize)
		}
		if csumStart := binary.LittleEndian.Uint16(got[6:8]); csumStart != 40 {
			t.Fatalf("csum_start = %d, want 40", csumStart)
		}
	})
}

type captureDispatcher struct {
	mu   sync.Mutex
	pkts []capturedPacket
	ch   chan struct{}
}

type capturedPacket struct {
	proto tcpip.NetworkProtocolNumber
	data  []byte
}

func (d *captureDispatcher) DeliverNetworkPacket(proto tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	v := pkt.ToView()
	defer v.Release()
	cp := append([]byte(nil), v.AsSlice()...)
	d.mu.Lock()
	d.pkts = append(d.pkts, capturedPacket{proto: proto, data: cp})
	d.mu.Unlock()
	select {
	case d.ch <- struct{}{}:
	default:
	}
}

func (d *captureDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

func TestVnetTUNDeviceReadWriteAndClose(t *testing.T) {
	for _, vnetHdr := range []bool{false, true} {
		name := "plain"
		if vnetHdr {
			name = "vnet"
		}
		t.Run(name, func(t *testing.T) {
			pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
			if err != nil {
				t.Fatalf("socketpair: %v", err)
			}
			defer unix.Close(pair[0])
			defer unix.Close(pair[1])

			ep, err := NewVnetTUNDevice([]int{pair[0]}, 1500, vnetHdr)
			if err != nil {
				t.Fatalf("NewVnetTUNDevice: %v", err)
			}
			gsoEP, ok := ep.(stack.GSOEndpoint)
			if !ok {
				t.Fatalf("endpoint does not implement stack.GSOEndpoint")
			}
			if vnetHdr {
				if gsoEP.SupportedGSO() != stack.HostGSOSupported || gsoEP.GSOMaxSize() != tunGSOMaxSize {
					t.Fatalf("unexpected GSO config: %v / %d", gsoEP.SupportedGSO(), gsoEP.GSOMaxSize())
				}
				if ep.Capabilities() != stack.CapabilityRXChecksumOffload {
					t.Fatalf("unexpected capabilities: %v", ep.Capabilities())
				}
			} else {
				if gsoEP.SupportedGSO() != stack.GSONotSupported || gsoEP.GSOMaxSize() != 0 {
					t.Fatalf("plain endpoint should disable GSO: %v / %d", gsoEP.SupportedGSO(), gsoEP.GSOMaxSize())
				}
			}

			disp := &captureDispatcher{ch: make(chan struct{}, 4)}
			ep.Attach(disp)
			defer ep.Close()

			// RX path: inject an IPv4 packet from peer socket and check delivery.
			inIP := make([]byte, 24)
			inIP[0] = 0x45
			// Leave TotalLength zero in vnet mode to verify TSO length fixup.
			if !vnetHdr {
				binary.BigEndian.PutUint16(inIP[2:4], uint16(len(inIP)))
			}
			var wireIn []byte
			if vnetHdr {
				wireIn = append(make([]byte, virtioNetHdrSize), inIP...)
			} else {
				wireIn = inIP
			}
			if _, err := unix.Write(pair[1], wireIn); err != nil {
				t.Fatalf("peer write: %v", err)
			}
			select {
			case <-disp.ch:
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for inbound packet")
			}
			disp.mu.Lock()
			if len(disp.pkts) != 1 || disp.pkts[0].proto != header.IPv4ProtocolNumber {
				t.Fatalf("unexpected captured packets: %+v", disp.pkts)
			}
			if gotLen := binary.BigEndian.Uint16(disp.pkts[0].data[2:4]); gotLen != uint16(len(inIP)) {
				t.Fatalf("ipv4 total length = %d, want %d", gotLen, len(inIP))
			}
			disp.mu.Unlock()

			// TX path: write one GSO packet through WritePackets and check framing on peer socket.
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				ReserveHeaderBytes: 40,
				Payload:            buffer.MakeWithData(make([]byte, 3000)),
			})
			defer pkt.DecRef()
			pkt.TransportHeader().Push(20)
			ipHdr := pkt.NetworkHeader().Push(20)
			ipHdr[0] = 0x45
			if vnetHdr {
				pkt.GSOOptions = stack.GSO{
					Type:       stack.GSOTCPv4,
					NeedsCsum:  true,
					L3HdrLen:   20,
					CsumOffset: header.TCPChecksumOffset,
					MSS:        1460,
				}
			}
			var pkts stack.PacketBufferList
			pkts.PushBack(pkt)
			n, tcpErr := ep.WritePackets(pkts)
			if tcpErr != nil || n != 1 {
				t.Fatalf("WritePackets = (%d, %v), want (1, nil)", n, tcpErr)
			}

			outBuf := make([]byte, 4096)
			gotN, err := unix.Read(pair[1], outBuf)
			if err != nil {
				t.Fatalf("peer read: %v", err)
			}
			if vnetHdr {
				if gotN != virtioNetHdrSize+3040 {
					t.Fatalf("wire length = %d, want %d", gotN, virtioNetHdrSize+3040)
				}
				if outBuf[0] != virtioNetHdrFlagNeedsCsum || outBuf[1] != virtioNetHdrGSOTCPv4 {
					t.Fatalf("unexpected vnet hdr flags/type: %x", outBuf[:virtioNetHdrSize])
				}
				if csumStart := binary.LittleEndian.Uint16(outBuf[6:8]); csumStart != 20 {
					t.Fatalf("csum_start = %d, want 20", csumStart)
				}
			} else if gotN != 3040 {
				t.Fatalf("wire length = %d, want 3040", gotN)
			}

			// Verify Close detaches and stops reader goroutines without hanging.
			ep.Close()
			if ep.IsAttached() {
				t.Fatal("endpoint still attached after Close")
			}
		})
	}
}
