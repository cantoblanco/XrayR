package newV2board_test

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	log "github.com/sirupsen/logrus"

	"github.com/cantoblanco/wyx2685-XrayR/api"
	"github.com/cantoblanco/wyx2685-XrayR/api/newV2board"
)

const token = "test+token&only"
const prefix = "/api/v1/server/UniProxy/"

func testClient(t *testing.T, cfg api.Config, wireType string, handler http.HandlerFunc) *newV2board.APIClient {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("token") != token || q.Get("node_id") != "7" || q.Get("node_type") != wireType {
			t.Error("unexpected UniProxy query parameters")
		}
		if r.Header.Get("X-Response-Format") == "msgpack" {
			t.Error("expected JSON, not msgpack")
		}
		switch r.URL.Path {
		case prefix + "config", prefix + "user", prefix + "alivelist":
			if r.Method != http.MethodGet {
				t.Error("expected GET")
			}
		case prefix + "push", prefix + "alive":
			if r.Method != http.MethodPost || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				t.Error("expected JSON POST")
			}
		default:
			t.Error("unexpected endpoint")
		}
		w.Header().Set("Content-Type", "application/json")
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	cfg.APIHost = server.URL + "/"
	cfg.NodeID = 7
	cfg.Key = token
	return newV2board.New(&cfg)
}

func configResponse(t *testing.T, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != prefix+"config" {
			t.Error("expected config endpoint")
		}
		io.WriteString(w, body)
	}
}

func TestVlessReality(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	for _, tc := range []struct {
		nodeType, settings, dest string
		xver                     uint64
	}{
		{"V2ray", `"server_port":"8443","xver":"1","dest":"target.test"`, "target.test:8443", 1},
		{"vless", `"server_port":9443,"xver":2,"dest":"2001:db8::1"`, "[2001:db8::1]:9443", 2},
		{"Vless", `"xver":0,"dest":"[2001:db8::2]:443"`, "[2001:db8::2]:443", 0},
		{"Vless", `"dest":null`, "sni.test:443", 0},
	} {
		t.Run(tc.dest, func(t *testing.T) {
			body := fmt.Sprintf(`{"server_port":"10443","network":"tcp","networkSettings":[],"tls":"2",
				"flow":"xtls-rprx-vision","encryption":null,"encryption_settings":[],
				"tls_settings":{"server_name":"sni.test","private_key":%q,"short_id":"abcd0123",%s},
				"base_config":{"push_interval":60,"pull_interval":60}}`, key, tc.settings)
			client := testClient(t, api.Config{NodeType: tc.nodeType, EnableVless: tc.nodeType == "V2ray"}, "vless", configResponse(t, body))
			node, err := client.GetNodeInfo()
			if err != nil {
				t.Fatal(err)
			}
			if !node.EnableVless || !node.EnableTLS || !node.EnableREALITY || node.VlessFlow != "xtls-rprx-vision" || node.Port != 10443 || node.TransportProtocol != "tcp" {
				t.Fatal("incorrect VLESS/REALITY flags or listener")
			}
			want := &api.REALITYConfig{Dest: tc.dest, ProxyProtocolVer: tc.xver, ServerNames: []string{"sni.test"}, PrivateKey: key, ShortIds: []string{"abcd0123"}}
			if !reflect.DeepEqual(node.REALITYConfig, want) {
				t.Fatal("incorrect REALITY settings")
			}
		})
	}
}

func TestTransportCompatibility(t *testing.T) {
	for _, tc := range []struct {
		nodeType, wireType, body, network, host, path, service string
		vless, tls                                             bool
	}{
		{"Vmess", "vmess", `{"server_port":80,"network":"ws","networkSettings":{"headers":{"Host":"ws.test"},"path":"/ws"},"tls":1}`, "ws", "ws.test", "/ws", "", false, true},
		{"V2ray", "vmess", `{"server_port":80,"network":"grpc","networkSettings":{"serviceName":"svc"},"tls":0}`, "grpc", "", "", "svc", false, false},
		{"Vless", "vless", `{"server_port":80,"network":"xhttp","networkSettings":{"host":"x.test","path":"/x","headers":[]},"tls":1,"tls_settings":[]}`, "xhttp", "x.test", "/x", "", true, true},
		{"Trojan", "trojan", `{"server_port":80,"network":null,"networkSettings":null}`, "tcp", "", "", "", false, true},
		{"Shadowsocks", "shadowsocks", `{"server_port":80,"cipher":"aes-128-gcm","obfs_settings":[]}`, "tcp", "", "", "", false, false},
	} {
		t.Run(tc.nodeType, func(t *testing.T) {
			cfg := api.Config{NodeType: tc.nodeType, EnableVless: tc.nodeType == "Vmess"}
			c := testClient(t, cfg, tc.wireType, configResponse(t, tc.body))
			n, err := c.GetNodeInfo()
			if err != nil {
				t.Fatal(err)
			}
			if n.NodeType != tc.nodeType || n.NodeID != 7 || n.Port != 80 || n.TransportProtocol != tc.network ||
				n.Host != tc.host || n.Path != tc.path || n.ServiceName != tc.service || n.EnableVless != tc.vless || n.EnableTLS != tc.tls || n.EnableREALITY || n.REALITYConfig != nil {
				t.Fatal("incorrect node mapping")
			}
			if tc.nodeType == "Shadowsocks" && n.CypherMethod != "aes-128-gcm" {
				t.Fatal("missing cipher")
			}
		})
	}
}

func TestNodeETagAndRules(t *testing.T) {
	local := filepath.Join(t.TempDir(), "rules")
	if err := os.WriteFile(local, []byte("\n[\nlocal\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	c := testClient(t, api.Config{NodeType: "Vmess", RuleListPath: local}, "vmess", func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		tag := r.Header.Get("If-None-Match")
		if (n == 1 || n == 5) && tag != "" || n >= 2 && n <= 4 && tag != `"good"` {
			t.Errorf("incorrect validator on call %d", n)
		}
		switch n {
		case 1:
			w.Header().Set("ETag", `"good"`)
			io.WriteString(w, `{"server_port":80,"network":"tcp","tls":0,"networkSettings":{"header":{"type":"none"}},"routes":[{"action":"block","id":9,"match":["remote"]},{"action":"dns","match":["domain:test"],"action_value":"192.0.2.1"}]}`)
		case 2:
			w.Header().Set("ETag", `"bad"`)
			io.WriteString(w, `{"server_port":65536}`)
		case 3:
			w.WriteHeader(304)
		default:
			io.WriteString(w, `{"server_port":80,"network":"tcp","tls":0,"routes":[{"action":"block","match":["["]}]}`)
		}
	})
	if rules, err := c.GetNodeRule(); err != nil || len(*rules) != 1 {
		t.Fatal("local rules unavailable before first config")
	}
	node, err := c.GetNodeInfo()
	if err != nil || len(node.NameServerConfig) != 1 || string(node.Header) != `{"type":"none"}` {
		t.Fatal("missing TCP or DNS config")
	}
	if _, err := c.GetNodeInfo(); err == nil {
		t.Fatal("invalid port cached")
	}
	if _, err := c.GetNodeInfo(); err == nil || err.Error() != api.NodeNotModified {
		t.Fatal("expected node 304")
	}
	if rules, err := c.GetNodeRule(); err != nil || len(*rules) != 2 || (*rules)[1].ID != 9 || !(*rules)[1].Pattern.MatchString("remote") {
		t.Fatal("lost rules from last good config")
	}
	for range 2 {
		if _, err := c.GetNodeInfo(); err != nil {
			t.Fatal(err)
		}
		if _, err := c.GetNodeRule(); err == nil {
			t.Error("accepted invalid regex")
		}
	}
}

func TestUserSync(t *testing.T) {
	var userCalls, aliveCalls atomic.Int32
	c := testClient(t, api.Config{NodeType: "Vless"}, "vless", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case prefix + "user":
			n := userCalls.Add(1)
			if n > 1 && r.Header.Get("If-None-Match") != `"users"` {
				t.Error("invalid user validator")
			}
			switch n {
			case 1:
				w.Header().Set("ETag", `"users"`)
				io.WriteString(w, `{"users":[{"id":"12","uuid":"test-user-a","speed_limit":"8","device_limit":2},{"id":14,"uuid":"test-user-b"}]}`)
			case 2:
				w.WriteHeader(304)
			case 3:
				w.Header().Set("ETag", `"bad"`)
				io.WriteString(w, `{"users":[{"id":12,"uuid":"test-user-a"},null]}`)
			default:
				io.WriteString(w, `{"users":[]}`)
			}
		case prefix + "alivelist":
			switch aliveCalls.Add(1) {
			case 1:
				io.WriteString(w, `{"alive":{"12":1}}`)
			case 2:
				io.WriteString(w, `{"alive":{"12":"2"}}`)
			default:
				w.WriteHeader(503)
			}
		default:
			t.Error("unexpected endpoint")
		}
	})
	users, err := c.GetUserList()
	if err != nil || len(*users) != 2 || c.AliveMap.Alive[12] != 1 {
		t.Fatal("failed initial sync")
	}
	u := (*users)[0]
	if u.UID != 12 || u.SpeedLimit != 1_000_000 || u.DeviceLimit != 2 || u.UUID != "test-user-a" || strings.Contains(u.Email, u.UUID) || (*users)[1].SpeedLimit != 0 {
		t.Fatal("wrong user mapping")
	}
	if _, err := c.GetUserList(); err == nil || err.Error() != api.UserNotModified || c.AliveMap.Alive[12] != 2 {
		t.Fatal("304 must still refresh online counts")
	}
	if _, err := c.GetUserList(); err == nil {
		t.Fatal("accepted partial user response")
	}
	if list, err := c.GetUserList(); err != nil || list == nil || *list == nil || len(*list) != 0 {
		t.Fatal("explicit empty user list must revoke all users")
	}
	if _, err := c.GetUserAlive(); err == nil || c.AliveMap.Alive[12] != 2 {
		t.Error("failed alive fetch erased good data or returned no error")
	}
}

func TestUserValidationAndOverrides(t *testing.T) {
	for _, body := range []string{`{}`, `{"users":null}`, `{"users":[{}]}`, `{"users":[{"id":1,"uuid":"a","device_limit":-1}]}`,
		`{"users":[{"id":1,"uuid":"a"},{"id":1,"uuid":"b"}]}`, `{"users":[{"id":1,"uuid":"a"},{"id":2,"uuid":"a"}]}`,
		`{"users":[{"id":1,"uuid":"a","speed_limit":2.5}]}`} {
		c := testClient(t, api.Config{NodeType: "Vmess"}, "vmess", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == prefix+"alivelist" {
				io.WriteString(w, `{"alive":{}}`)
				return
			}
			io.WriteString(w, body)
		})
		if _, err := c.GetUserList(); err == nil {
			t.Error("accepted malformed user response")
		}
	}
	c := testClient(t, api.Config{NodeType: "Shadowsocks", SpeedLimit: 0.5, DeviceLimit: 3}, "shadowsocks", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == prefix+"alivelist" {
			io.WriteString(w, `{"alive":{}}`)
			return
		}
		io.WriteString(w, `{"users":[{"id":1,"uuid":"fixture","speed_limit":10,"device_limit":1}]}`)
	})
	users, err := c.GetUserList()
	if err != nil || len(*users) != 1 || (*users)[0].Passwd != "fixture" || (*users)[0].DeviceLimit != 3 || (*users)[0].SpeedLimit != 62500 {
		t.Fatal("local overrides or Shadowsocks password lost")
	}
}

func TestReports(t *testing.T) {
	var calls atomic.Int32
	c := testClient(t, api.Config{NodeType: "V2ray", EnableVless: true}, "vless", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error("missing body")
		}
		switch r.URL.Path {
		case prefix + "push":
			if string(body) != `{"1":[9007199254740995,10],"2":[0,3]}` {
				t.Error("wrong totals or upload/download order")
			}
		case prefix + "alive":
			if string(body) != `{"1":["192.0.2.1","2001:db8::1"]}` {
				t.Error("wrong online payload")
			}
		default:
			t.Error("unexpected endpoint")
		}
		io.WriteString(w, `{"data":true}`)
	})
	if err := c.ReportUserTraffic(&[]api.UserTraffic{{UID: 1, Upload: 9007199254740993, Download: 4}, {UID: 2, Download: 3}, {UID: 1, Upload: 2, Download: 6}}); err != nil {
		t.Fatal(err)
	}
	if err := c.ReportNodeOnlineUsers(&[]api.OnlineUser{{UID: 1, IP: "192.0.2.1"}, {UID: 1, IP: "2001:db8::1"}}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []*[]api.UserTraffic{nil, {{UID: 1, Upload: math.MaxInt64}, {UID: 1, Upload: 1}}, {{UID: 0}}, {{UID: 1, Download: -1}}} {
		if c.ReportUserTraffic(bad) == nil {
			t.Error("invalid traffic accepted")
		}
	}
	if calls.Load() != 2 {
		t.Error("invalid traffic reached panel")
	}
}

func TestErrorsAreRedactedAndPostsAreNotReplayed(t *testing.T) {
	var logs bytes.Buffer
	old := log.StandardLogger().Out
	log.SetOutput(&logs)
	defer log.SetOutput(old)
	const marker = "sensitive-test-marker"
	for _, body := range []string{`{"data":false}`, `{"data":true,"error":"sensitive-test-marker"}`, `{"error":"sensitive-test-marker"}`, `{"data":"true"}`, `sensitive-test-marker`, "error", "redirect", "disconnect"} {
		var calls atomic.Int32
		c := testClient(t, api.Config{NodeType: "Vless"}, "vless", func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			switch body {
			case "error":
				http.Error(w, marker, 500)
			case "redirect":
				http.Redirect(w, r, prefix+"user", 307)
			case "disconnect":
				panic(http.ErrAbortHandler)
			default:
				io.WriteString(w, body)
			}
		})
		c.Debug()
		for _, err := range []error{
			c.ReportUserTraffic(&[]api.UserTraffic{{UID: 1, Upload: 5}}),
			c.ReportNodeOnlineUsers(&[]api.OnlineUser{{UID: 1, IP: "192.0.2.1"}}),
		} {
			if err == nil || strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), "token") || strings.Contains(err.Error(), "192.0.2.1") {
				t.Error("missing or unredacted report error")
			}
		}
		if calls.Load() != 2 {
			t.Fatal("POST replayed")
		}
	}
	for _, bad := range []string{
		`{"server_port":1,"network":"tcp","tls":2,"tls_settings":{"private_key":"sensitive-test-marker"}}`,
		`{"server_port":1,"tls":1,"encryption":"unsupported","encryption_settings":{"password":"sensitive-test-marker"}}`,
		`{"server_port":1,"network":"tcp"}`, `{"server_port":1,"tls":null}`, `{"server_port":-1}`, `{"server_port":"sensitive-test-marker"}`, `{"server_port":1,"tls":4}`,
	} {
		c := testClient(t, api.Config{NodeType: "Vless"}, "vless", configResponse(t, bad))
		c.Debug()
		if _, err := c.GetNodeInfo(); err == nil || strings.Contains(err.Error(), marker) {
			t.Error("missing or unredacted config error")
		}
	}
	info := newV2board.New(&api.Config{APIHost: "https://name:sensitive-test-marker@panel.test/path?query=sensitive-test-marker", Key: token}).Describe()
	if info.APIHost != "https://panel.test" || info.Key != "" {
		t.Error("credentials in description")
	}
	for _, s := range []string{marker, "token", "192.0.2.1"} {
		if strings.Contains(logs.String(), s) {
			t.Error("sensitive debug logs")
		}
	}
}

func TestConcurrentRefresh(t *testing.T) {
	c := testClient(t, api.Config{NodeType: "Vmess"}, "vmess", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case prefix + "user":
			io.WriteString(w, `{"users":[]}`)
		case prefix + "config":
			io.WriteString(w, `{"server_port":80,"network":"tcp","tls":0}`)
		case prefix + "alivelist":
			io.WriteString(w, `{"alive":{"1":1}}`)
		}
	})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if _, err := c.GetNodeInfo(); err != nil {
				t.Error(err)
			}
			if _, err := c.GetUserList(); err != nil {
				t.Error(err)
			}
			if _, err := c.GetNodeRule(); err != nil {
				t.Error(err)
			}
			if counts, err := c.GetUserAlive(); err != nil {
				t.Error(err)
			} else {
				counts[1]++
			}
		})
	}
	wg.Wait()
	if c.AliveMap.Alive[1] != 1 {
		t.Fatal("mutable counts leaked to caller")
	}
}

func TestConfigReplayedAfterUserFailure(t *testing.T) {
	c := testClient(t, api.Config{NodeType: "Vmess"}, "vmess", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case prefix + "config":
			if r.Header.Get("If-None-Match") != "" {
				t.Error("unapplied config was cached")
			}
			w.Header().Set("ETag", `"pending"`)
			io.WriteString(w, `{"server_port":80,"network":"ws","tls":1}`)
		case prefix + "user":
			w.WriteHeader(500)
		default:
			t.Error("unexpected request")
		}
	})
	if _, err := c.GetNodeInfo(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetUserList(); err == nil {
		t.Fatal("expected user error")
	}
	if _, err := c.GetNodeInfo(); err != nil {
		t.Fatal(err)
	}
}

func TestInvalidRealitySettings(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, field := range []string{
		`"server_port":"0"`, `"server_port":65536`, `"xver":"3"`,
		`"dest":"source.test:invalid"`, `"short_id":"xyz"`, `"short_id":"abcdabcdabcdabcdab"`,
	} {
		body := fmt.Sprintf(`{"server_port":443,"network":"tcp","tls":2,"tls_settings":{"private_key":%q,"server_name":"sni.test",%s}}`, key, field)
		c := testClient(t, api.Config{NodeType: "Vless"}, "vless", configResponse(t, body))
		if _, err := c.GetNodeInfo(); err == nil || strings.Contains(err.Error(), key) {
			t.Error("unsafe REALITY setting accepted or exposed")
		}
	}
}
