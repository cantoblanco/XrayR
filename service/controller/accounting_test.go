package controller

import (
	"github.com/cantoblanco/wyx2685-XrayR/api"
	"github.com/xtls/xray-core/app/stats"
	"testing"
)

func TestAccountingPreservesInFlightBytes(t *testing.T) {
	var c stats.Counter
	c.Add(123)
	batch := []counterSnapshot{{&c, c.Value()}}
	c.Add(47)
	acknowledgeTraffic(batch)
	if c.Value() != 47 {
		t.Fatal("bytes lost during report")
	}
}
func TestUserDiff(t *testing.T) {
	a, b := api.UserInfo{UID: 1}, api.UserInfo{UID: 2}
	old, updated := []api.UserInfo{a}, []api.UserInfo{b, b}
	d, n := compareUserList(&old, &updated)
	if len(d) != 1 || d[0] != a || len(n) != 1 || n[0] != b {
		t.Fatal("unexpected user delta")
	}
}
func TestMissingRealitySettings(t *testing.T) {
	n := &api.NodeInfo{NodeType: "V2ray", EnableVless: true, TransportProtocol: "tcp", Port: 443, EnableREALITY: true}
	for _, cfg := range []*Config{{DisableLocalREALITYConfig: true}, {EnableREALITY: true}, {EnableREALITY: true, REALITYConfigs: &REALITYConfig{Dest: "localhost:443"}}} {
		if _, err := InboundBuilder(cfg, n, "test"); err == nil {
			t.Fatal("accepted incomplete REALITY settings")
		}
	}
}
