package mydispatcher

import (
	"context"
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"
)

// Each read exposes exactly one fragment, including after the sniffer gives up.
type lifecycleReader []string

func (r *lifecycleReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if len(*r) == 0 {
		return nil, io.EOF
	}
	part := (*r)[0]
	*r = (*r)[1:]
	return buf.MergeBytes(nil, []byte(part)), nil
}

type lifecycleManager struct {
	outbound.Manager
	handler outbound.Handler
}

func (m lifecycleManager) GetHandler(string) outbound.Handler { return m.handler }

type lifecycleHandler struct {
	outbound.Handler
	release  chan struct{}
	calls    int
	protocol string
	payload  []byte
	err      error
}

func (*lifecycleHandler) Tag() string { return "test" }

func (h *lifecycleHandler) Dispatch(ctx context.Context, link *transport.Link) {
	h.calls++
	h.protocol = session.ContentFromContext(ctx).Protocol
	h.payload, h.err = io.ReadAll(&buf.BufferedReader{Reader: link.Reader})
	<-h.release
}

func TestDirectLifecycle(t *testing.T) {
	const request = "POST /path HTTP/1.1\r\n"
	const host = "Host: example.org\r\n"
	const length = "Content-Length: 4\r\n"
	for _, tc := range []struct {
		name     string
		sniff    bool
		input    lifecycleReader
		protocol string
	}{
		{"disabled", false, lifecycleReader{request, host, length, "\r\ndata"}, ""},
		{"recognized", true, lifecycleReader{request, host, length, "\r\ndata"}, "http1"},
		// Two inconclusive reads exhaust the sniff budget before Host arrives.
		{"fallback", true, lifecycleReader{request, length, host, "\r\ndata"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// Let Xray's timeout goroutines finish on the virtual clock.
				defer time.Sleep(time.Second)
				ctx := session.ContextWithInbound(t.Context(), &session.Inbound{})
				ctx = session.ContextWithContent(ctx, &session.Content{
					SniffingRequest: session.SniffingRequest{Enabled: tc.sniff},
				})
				h := &lifecycleHandler{release: make(chan struct{})}
				d := &DefaultDispatcher{ohm: lifecycleManager{handler: h}}
				want := strings.Join(tc.input, "")
				link := &transport.Link{Reader: &tc.input, Writer: buf.Discard}
				dest := net.TCPDestination(net.DomainAddress("original.test"), 80)
				done := make(chan error, 1)
				go func() { done <- d.DispatchLink(ctx, dest, link) }()
				synctest.Wait()
				// The handler has drained the stream but still owns the connection.
				if h.calls != 1 || len(done) != 0 {
					t.Errorf("before outbound release: calls=%d, returned=%t", h.calls, len(done) != 0)
				}
				close(h.release)
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				if h.protocol != tc.protocol {
					t.Errorf("protocol = %q, want %q", h.protocol, tc.protocol)
				}
				if h.err != nil || string(h.payload) != want || h.calls != 1 {
					t.Errorf("outbound calls=%d, read error=%v, got %q, want %q", h.calls, h.err, h.payload, want)
				}
			})
		})
	}
}
