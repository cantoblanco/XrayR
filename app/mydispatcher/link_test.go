package mydispatcher

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"
)

type directReader struct{}

func (directReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	return buf.MergeBytes(nil, []byte("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")), nil
}

func TestDirectLinkWithNonPipeReader(t *testing.T) {
	// A direct inbound provides its own reader. Sniffing must not assume *pipe.Reader.
	ctx := session.ContextWithContent(context.Background(), &session.Content{SniffingRequest: session.SniffingRequest{Enabled: true}})
	ctx = session.ContextWithInbound(ctx, &session.Inbound{})
	d := &DefaultDispatcher{ohm: testOutbounds{}}
	err := d.DispatchLink(ctx, net.TCPDestination(net.DomainAddress("example.org"), 443), &transport.Link{Reader: directReader{}, Writer: buf.Discard})
	if err != nil {
		t.Fatal(err)
	}
}

type testOutbounds struct{ outbound.Manager }

func (testOutbounds) GetHandler(string) outbound.Handler  { return nil }
func (testOutbounds) GetDefaultHandler() outbound.Handler { return nil }
