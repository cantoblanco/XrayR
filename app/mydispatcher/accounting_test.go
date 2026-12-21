package mydispatcher

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/cantoblanco/XrayR/api"
	"github.com/cantoblanco/XrayR/common/limiter"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
)

type accountingPolicy struct{ policy.Manager }

func (accountingPolicy) ForLevel(uint32) policy.Session {
	return policy.Session{Stats: policy.Stats{UserUplink: true, UserDownlink: true}}
}

type accountingOutbounds struct {
	outbound.Manager
	handler outbound.Handler
}

func (m accountingOutbounds) GetHandler(string) outbound.Handler { return m.handler }

type accountingHandler struct {
	outbound.Handler
	dispatch func(*transport.Link)
}

func (accountingHandler) Tag() string { return "test-out" }

func (h accountingHandler) Dispatch(_ context.Context, link *transport.Link) { h.dispatch(link) }

func TestDirectAccounting(t *testing.T) {
	t.Run("plain", func(t *testing.T) { checkDirectAccounting(t, false) })
	t.Run("sniff", func(t *testing.T) { checkDirectAccounting(t, true) })
}

func checkDirectAccounting(t *testing.T, sniff bool) {
	const tag, user = "test-in", "test-in|test@example.org|7"
	const header = "POST / HTTP/1.1\r\nHost: example.org\r\nContent-Length: 14\r\n\r\n"
	const body, reply = "uplink payload", "more downlink data"
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	sm, err := stats.NewManager(ctx, &stats.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer sm.Close()
	handler := new(accountingHandler)
	d := new(DefaultDispatcher)
	if err := d.Init(&Config{}, accountingOutbounds{handler: handler}, nil, accountingPolicy{}, sm, nil); err != nil {
		t.Fatal(err)
	}
	users := []api.UserInfo{{UID: 7, Email: "test@example.org", SpeedLimit: 1024, DeviceLimit: 1}}
	if err := d.Limiter.AddInboundLimiter(tag, 0, &users, nil); err != nil {
		t.Fatal(err)
	}
	// Freeze refill on the real shared bucket, not the clock. Each direction
	// must debit every byte once, including bytes replayed after sniffing.
	bucket, limited, rejected := d.Limiter.GetUserBucket(tag, user, "192.0.2.1", false)
	if !limited || rejected {
		t.Fatal("expected a limited, permitted user")
	}
	bucket.SetLimit(0)
	checkTokens := func(used int) {
		t.Helper()
		if got, want := bucket.Tokens(), float64(bucket.Burst()-used); got != want {
			t.Fatalf("remaining rate tokens=%v, want %v", got, want)
		}
	}
	calls := 0
	handler.dispatch = func(link *transport.Link) {
		calls++
		var got bytes.Buffer
		if err := buf.Copy(link.Reader, buf.NewWriter(&got)); err != nil {
			t.Fatal(err)
		}
		if got.String() != header+body {
			t.Fatalf("unexpected uplink: %q", got.String())
		}
		checkTokens(len(header + body))
		for _, part := range []string{"more ", "downlink data"} {
			if err := link.Writer.WriteMultiBuffer(buf.MergeBytes(nil, []byte(part))); err != nil {
				t.Fatal(err)
			}
		}
	}
	var received bytes.Buffer
	dispatch := func(ip string) error {
		in := &session.Inbound{Tag: tag, User: &protocol.MemoryUser{Email: user},
			Source: net.TCPDestination(net.ParseAddress(ip), 1234)}
		c := session.ContextWithInbound(ctx, in)
		c = session.ContextWithContent(c, &session.Content{SniffingRequest: session.SniffingRequest{Enabled: sniff}})
		link := &transport.Link{
			Reader: buf.NewReader(io.MultiReader(strings.NewReader(header), strings.NewReader(body))),
			Writer: buf.NewWriter(&received),
		}
		return d.DispatchLink(c, net.TCPDestination(net.DomainAddress("example.org"), 80), link)
	}
	if err := dispatch("192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	// A full online snapshot must reject a new source before dispatch or billing.
	info, _ := d.Limiter.InboundInfo.Load(tag)
	info.(*limiter.InboundInfo).SetAliveList(map[int]int{7: 1})
	if err := dispatch("192.0.2.2"); err == nil {
		t.Fatal("second device accepted")
	}
	if calls != 1 || received.String() != reply {
		t.Fatalf("dispatches=%d downlink=%q", calls, received.String())
	}
	for direction, want := range map[string]int{"uplink": len(header + body), "downlink": len(reply)} {
		c := sm.GetCounter("user>>>" + user + ">>>traffic>>>" + direction)
		if c == nil || c.Value() != int64(want) {
			t.Fatalf("%s counter=%v, want %d bytes", direction, c, want)
		}
	}
	checkTokens(len(header+body) + len(reply))
}
