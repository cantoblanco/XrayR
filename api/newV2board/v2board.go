package newV2board

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-resty/resty/v2"
	log "github.com/sirupsen/logrus"

	"github.com/cantoblanco/wyx2685-XrayR/api"
)

const uniProxy = "/api/v1/server/UniProxy/"

type APIClient struct {
	client        *resty.Client
	APIHost       string
	NodeID        int
	Key           string
	NodeType      string
	EnableVless   bool
	VlessFlow     string
	SpeedLimit    float64
	DeviceLimit   int
	LocalRuleList []api.DetectRule
	debug         atomic.Bool
	nodeMu        sync.Mutex
	nodeTag       string
	routes        []route
	userMu        sync.Mutex
	userTag       string
	AliveMap      *AliveMap
}

// Resty's retry logger includes the request URL (and hence the token).
// Log only endpoint names and status codes in request instead.
type silentLogger struct{}

func (silentLogger) Errorf(string, ...any) {}
func (silentLogger) Warnf(string, ...any)  {}
func (silentLogger) Debugf(string, ...any) {}

func New(cfg *api.Config) *APIClient {
	nodeType := strings.TrimSpace(cfg.NodeType)
	switch strings.ToLower(nodeType) {
	case "v2ray":
		nodeType = "V2ray"
	case "vless":
		nodeType = "Vless"
	case "vmess":
		nodeType = "Vmess"
	case "trojan":
		nodeType = "Trojan"
	case "shadowsocks":
		nodeType = "Shadowsocks"
	}
	vless := nodeType == "Vless" || (nodeType == "V2ray" && cfg.EnableVless)
	wireType := strings.ToLower(nodeType)
	if nodeType == "V2ray" {
		wireType = "vmess"
		if vless {
			wireType = "vless"
		}
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5
	}
	client := resty.New().
		SetLogger(silentLogger{}).
		SetTimeout(time.Duration(timeout)*time.Second).
		SetBaseURL(cfg.APIHost).
		SetHeader("Accept", "application/json").
		SetHeader("X-Response-Format", "json").
		SetQueryParams(map[string]string{
			"node_id":   strconv.Itoa(cfg.NodeID),
			"node_type": wireType,
			"token":     cfg.Key,
		})
	// Neither redirect credentials/POST bodies nor replay a potentially
	// accepted traffic delta after a lost response. Keep read retries.
	client.GetClient().CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	client.SetRetryCount(3).AddRetryCondition(func(r *resty.Response, err error) bool {
		return err != nil && r != nil && r.Request != nil && r.Request.Method == http.MethodGet
	})
	return &APIClient{
		client:        client,
		NodeID:        cfg.NodeID,
		Key:           cfg.Key,
		APIHost:       cfg.APIHost,
		NodeType:      nodeType,
		EnableVless:   vless,
		VlessFlow:     cfg.VlessFlow,
		SpeedLimit:    cfg.SpeedLimit,
		DeviceLimit:   cfg.DeviceLimit,
		LocalRuleList: readLocalRuleList(cfg.RuleListPath),
		AliveMap:      &AliveMap{Alive: make(map[int]int)},
	}
}

func readLocalRuleList(path string) []api.DetectRule {
	if path == "" {
		return nil
	}
	file, err := os.Open(path)
	if err != nil {
		log.Warn("UniProxy: cannot open local rule file")
		return nil
	}
	defer file.Close()

	var rules []api.DetectRule
	scanner := bufio.NewScanner(file)
	for line := 1; scanner.Scan(); line++ {
		if strings.TrimSpace(scanner.Text()) == "" {
			continue
		}
		pattern, err := regexp.Compile(scanner.Text())
		if err != nil {
			log.Warnf("UniProxy: invalid local rule at line %d", line)
			continue
		}
		rules = append(rules, api.DetectRule{ID: -1, Pattern: pattern})
	}
	if scanner.Err() != nil {
		log.Warn("UniProxy: cannot read local rule file")
	}
	return rules
}

// Describe is used to populate controller logs, not to authenticate.
func (c *APIClient) Describe() api.ClientInfo {
	info := api.ClientInfo{NodeID: c.NodeID, NodeType: c.NodeType}
	if u, err := url.Parse(c.APIHost); err == nil && u.Host != "" {
		info.APIHost = u.Scheme + "://" + u.Host
	}
	return info
}

func (c *APIClient) Debug() {
	c.debug.Store(true)
}

// request never propagates raw URLs, transport errors or response bodies.
// A nil body is a GET; all reports are JSON POSTs.
func (c *APIClient) request(endpoint, tag, notModified string, body, dst any) (string, error) {
	switch c.NodeType {
	case "V2ray", "Trojan", "Shadowsocks", "Vmess", "Vless":
	default:
		return "", errors.New("unsupported node type")
	}
	req := c.client.R()
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
		req.SetBody(body)
	} else if tag != "" {
		req.SetHeader("If-None-Match", tag)
	}
	res, err := req.Execute(method, uniProxy+endpoint)
	if err != nil || res == nil || res.RawResponse == nil {
		return "", fmt.Errorf("UniProxy %s: transport error", endpoint)
	}
	status := res.StatusCode()
	if c.debug.Load() {
		log.Printf("UniProxy %s %s: HTTP %d", method, endpoint, status)
	}
	if status == http.StatusNotModified && tag != "" && notModified != "" {
		return "", errors.New(notModified)
	}
	if status < 200 || status >= 300 {
		return "", fmt.Errorf("UniProxy %s: HTTP %d", endpoint, status)
	}
	if json.Unmarshal(res.Body(), dst) != nil {
		return "", fmt.Errorf("UniProxy %s: invalid JSON response", endpoint)
	}
	return res.Header().Get("ETag"), nil
}

func (c *APIClient) get(endpoint, tag, notModified string, dst any) (string, error) {
	return c.request(endpoint, tag, notModified, nil, dst)
}

func (c *APIClient) report(endpoint string, body any) error {
	var ack struct {
		Data  bool            `json:"data"`
		Error json.RawMessage `json:"error"`
	}
	if _, err := c.request(endpoint, "", "", body, &ack); err != nil {
		return err
	}
	if !ack.Data || (ack.Error != nil && string(ack.Error) != "null") {
		return fmt.Errorf("UniProxy %s: missing positive acknowledgement", endpoint)
	}
	return nil
}

func (c *APIClient) GetUserList() (*[]api.UserInfo, error) {
	c.userMu.Lock()
	defer c.userMu.Unlock()

	users, err := c.fetchUsers()
	if err != nil && err.Error() != api.UserNotModified {
		// The controller applies a new node only after this step succeeds.
		// Force a full config fetch next time so a 304 cannot hide that update.
		c.nodeMu.Lock()
		c.nodeTag = ""
		c.nodeMu.Unlock()
		return nil, err
	}
	// The online counts have a different lifetime from the user ETag.
	// An alivelist failure must not block password changes or revocations.
	if aliveErr := c.refreshAlive(); aliveErr != nil {
		log.Warn(aliveErr)
	}
	return users, err
}

func (c *APIClient) fetchUsers() (*[]api.UserInfo, error) {
	var response struct {
		Users []user `json:"users"`
	}
	tag, err := c.get("user", c.userTag, api.UserNotModified, &response)
	if err != nil {
		return nil, err
	}
	// [] revokes all current users; null or a missing key is a bad response.
	if response.Users == nil {
		return nil, errors.New("UniProxy user: missing users array")
	}
	users := make([]api.UserInfo, 0, len(response.Users))
	ids := make(map[int]bool, len(response.Users))
	uuids := make(map[string]bool, len(response.Users))
	for i, user := range response.Users {
		id := int(user.Id)
		uuid := strings.TrimSpace(user.Uuid)
		if id <= 0 || uuid == "" || ids[id] || uuids[uuid] || user.SpeedLimit < 0 || user.DeviceLimit < 0 {
			return nil, fmt.Errorf("UniProxy user: invalid or duplicate user at index %d", i)
		}
		ids[id], uuids[uuid] = true, true

		speed := float64(user.SpeedLimit)
		if c.SpeedLimit > 0 {
			speed = c.SpeedLimit
		}
		bytesPerSecond := speed * 1_000_000 / 8
		if bytesPerSecond >= math.MaxUint64 {
			return nil, fmt.Errorf("UniProxy user: speed limit overflow at index %d", i)
		}
		u := api.UserInfo{
			UID:  id,
			UUID: uuid,
			// Xray exposes the email in access logs. Do not use the UUID.
			Email:       strconv.Itoa(id) + "@v2board.user",
			SpeedLimit:  uint64(bytesPerSecond),
			DeviceLimit: int(user.DeviceLimit),
		}
		if c.DeviceLimit > 0 {
			u.DeviceLimit = c.DeviceLimit
		}
		if c.NodeType == "Shadowsocks" {
			u.Passwd = uuid
		}
		users = append(users, u)
	}
	c.userTag = tag
	return &users, nil
}

func (c *APIClient) GetUserAlive() (map[int]int, error) {
	c.userMu.Lock()
	defer c.userMu.Unlock()
	if err := c.refreshAlive(); err != nil {
		return nil, err
	}
	return maps.Clone(c.AliveMap.Alive), nil
}

// refreshAlive publishes immutable snapshots; caller holds userMu.
func (c *APIClient) refreshAlive() error {
	var result struct {
		Alive map[int]*panelInt `json:"alive"`
	}
	if _, err := c.get("alivelist", "", "", &result); err != nil {
		return err
	}
	if result.Alive == nil {
		return errors.New("UniProxy alivelist: missing alive map")
	}
	alive := make(map[int]int, len(result.Alive))
	for id, count := range result.Alive {
		if id <= 0 || count == nil || *count < 0 {
			return errors.New("UniProxy alivelist: invalid count")
		}
		alive[id] = int(*count)
	}
	c.AliveMap.Alive = alive
	return nil
}

func (c *APIClient) ReportUserTraffic(traffic *[]api.UserTraffic) error {
	if traffic == nil {
		return errors.New("UniProxy push: nil traffic")
	}
	data := make(map[int][2]int64, len(*traffic))
	for _, t := range *traffic {
		totals := data[t.UID]
		if t.UID <= 0 || t.Upload < 0 || t.Download < 0 ||
			totals[0] > math.MaxInt64-t.Upload || totals[1] > math.MaxInt64-t.Download {
			return errors.New("UniProxy push: invalid traffic")
		}
		data[t.UID] = [2]int64{totals[0] + t.Upload, totals[1] + t.Download}
	}
	return c.report("push", data)
}

func (c *APIClient) ReportNodeOnlineUsers(online *[]api.OnlineUser) error {
	if online == nil {
		return errors.New("UniProxy alive: nil online users")
	}
	data := make(map[int][]string)
	for _, u := range *online {
		if u.UID <= 0 || strings.TrimSpace(u.IP) == "" {
			return errors.New("UniProxy alive: invalid online user")
		}
		data[u.UID] = append(data[u.UID], u.IP)
	}
	return c.report("alive", data)
}

func (c *APIClient) ReportNodeStatus(*api.NodeStatus) error { return nil }

func (c *APIClient) ReportIllegal(*[]api.DetectResult) error { return nil }
