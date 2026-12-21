package mydispatcher

import (
	"context"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
)

type scriptedRead struct {
	payload string
	err     error
	delay   time.Duration
}

type sniffReads struct {
	steps []scriptedRead
	waits []time.Duration
}

func (r *sniffReads) ReadMultiBufferTimeout(d time.Duration) (buf.MultiBuffer, error) {
	r.waits = append(r.waits, d)
	if len(r.steps) == 0 {
		return nil, io.EOF
	}
	step := r.steps[0]
	r.steps = r.steps[1:]
	time.Sleep(step.delay)
	return buf.MergeBytes(nil, []byte(step.payload)), step.err
}
func (r *sniffReads) ReadMultiBuffer() (buf.MultiBuffer, error) {
	return r.ReadMultiBufferTimeout(0)
}

func TestSniffReadBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reads := &sniffReads{steps: []scriptedRead{{payload: "G", delay: 65 * time.Millisecond}, {payload: "ET / HTTP/1.1\r\nHost: example.org\r\n\r\n"}}}
		cr := &cachedReader{reader: reads}
		defer cr.Interrupt()
		h, err := sniffer(context.Background(), cr, false, net.Network_TCP)
		if err != nil || h.Domain() != "example.org" {
			t.Fatalf("sniff: %v / %v", h, err)
		}
		if len(reads.waits) != 2 || reads.waits[0] != 200*time.Millisecond || reads.waits[1] != 135*time.Millisecond {
			t.Fatalf("expected a single 200ms budget, got %v", reads.waits)
		}
	})
}

func TestSniffReadFailure(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		payload string
	}{
		{"read failure", io.ErrUnexpectedEOF, ""},
		{"final data", io.EOF, "partial"},
		{"timeout", buf.ErrReadTimeout, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := &sniffReads{steps: []scriptedRead{{payload: tc.payload, err: tc.err}, {payload: "next"}}}
			cr := &cachedReader{reader: reads}
			defer cr.Interrupt()
			_, err := sniffer(context.Background(), cr, false, net.Network_TCP)
			if !errors.Is(err, tc.err) || len(reads.waits) != 1 {
				t.Fatalf("err = %v, reads = %d", err, len(reads.waits))
			}
			if tc.payload != "" {
				mb, err := cr.ReadMultiBuffer()
				defer buf.ReleaseMulti(mb)
				if err != nil || mb.String() != tc.payload {
					t.Fatalf("final bytes %q, err %v", mb.String(), err)
				}
			}
			mb, err := cr.ReadMultiBufferTimeout(time.Second)
			defer buf.ReleaseMulti(mb)
			if tc.err == buf.ErrReadTimeout {
				if err != nil || mb.String() != "next" {
					t.Fatalf("timed out sniff must not stop forwarding: %v", err)
				}
			} else if !errors.Is(err, tc.err) || !mb.IsEmpty() || len(reads.waits) != 1 {
				t.Fatalf("underlying error not preserved: %v, reads = %d", err, len(reads.waits))
			}
		})
	}
}

func TestSniffMatchedProtocolNeedsData(t *testing.T) {
	calls := 0
	s := &Sniffer{sniffer: []protocolSnifferWithMetadata{
		{network: net.Network_TCP, protocolSniffer: func(context.Context, []byte) (SniffResult, error) { calls++; return nil, protocol.ErrProtoNeedMoreData }},
		{network: net.Network_TCP, protocolSniffer: func(context.Context, []byte) (SniffResult, error) {
			t.Fatal("matched protocol fell through")
			return nil, nil
		}},
	}}
	_, err := s.Sniff(context.Background(), []byte("fragment"), net.Network_TCP)
	if err != protocol.ErrProtoNeedMoreData || calls != 1 || len(s.sniffer) != 1 {
		t.Fatalf("pending sniffer lost: %v", err)
	}
}

func TestSniffNoRead(t *testing.T) {
	for _, meta := range []bool{false, true} {
		reads := new(sniffReads)
		ctx, cancel := context.WithCancel(context.Background())
		if !meta {
			cancel()
		}
		_, err := sniffer(ctx, &cachedReader{reader: reads}, meta, net.Network_TCP)
		cancel()
		if len(reads.waits) != 0 || (!meta && !errors.Is(err, context.Canceled)) {
			t.Fatalf("metadataOnly=%v: %v, reads=%v", meta, err, reads.waits)
		}
	}
}

// Exercise the actual core timeout adapter: when inspection times out the
// in-flight read still belongs to the stream; a second read would lose data.
type delayedPrefix struct{ calls int }

func (r *delayedPrefix) ReadMultiBuffer() (buf.MultiBuffer, error) {
	r.calls++
	if r.calls > 1 {
		return nil, io.EOF
	}
	time.Sleep(250 * time.Millisecond)
	return buf.MergeBytes(nil, []byte("late prefix")), nil
}

func TestSniffTimeoutKeepsPendingRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := new(delayedPrefix)
		cr := cacheReader(src)
		defer cr.Interrupt()
		start := time.Now()
		_, err := sniffer(context.Background(), cr, false, net.Network_TCP)
		if !errors.Is(err, buf.ErrReadTimeout) || time.Since(start) != 200*time.Millisecond {
			t.Fatalf("timeout: %v after %v", err, time.Since(start))
		}
		mb, err := cr.ReadMultiBuffer()
		defer buf.ReleaseMulti(mb)
		if err != nil || mb.String() != "late prefix" || src.calls != 1 {
			t.Fatalf("prefix %q, err=%v, reads=%d", mb.String(), err, src.calls)
		}
	})
}
