package newV2board

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/infra/conf"

	"github.com/cantoblanco/wyx2685-XrayR/api"
)

// GetNodeInfo publishes only complete, valid configs and their validators.
func (c *APIClient) GetNodeInfo() (*api.NodeInfo, error) {
	c.nodeMu.Lock()
	defer c.nodeMu.Unlock()

	var server serverConfig
	tag, err := c.get("config", c.nodeTag, api.NodeNotModified, &server)
	if err != nil {
		return nil, err
	}
	node, err := c.parseNode(&server)
	if err != nil {
		return nil, fmt.Errorf("UniProxy config: %w", err)
	}

	c.routes = server.Routes
	c.nodeTag = tag
	return node, nil
}

func (c *APIClient) parseNode(s *serverConfig) (*api.NodeInfo, error) {
	if s.ServerPort < 1 || s.ServerPort > 65535 {
		return nil, errors.New("invalid server_port")
	}
	node := &api.NodeInfo{
		NodeType:          c.NodeType,
		NodeID:            c.NodeID,
		Port:              uint32(s.ServerPort),
		TransportProtocol: strings.ToLower(strings.TrimSpace(s.Network)),
	}
	for _, r := range s.Routes {
		if r.Action == "dns" {
			node.NameServerConfig = append(node.NameServerConfig, &conf.NameServerConfig{
				Address: &conf.Address{Address: xnet.ParseAddress(r.ActionValue)},
				Domains: r.Match,
			})
		}
	}
	switch c.NodeType {
	case "Shadowsocks":
		node.TransportProtocol = "tcp"
		node.CypherMethod = s.Cipher
		node.ServerKey = s.ServerKey
		if s.Obfs == "http" {
			var obfs struct{ Path string }
			if decodeSettings(s.ObfsSettings, &obfs) != nil {
				return nil, errors.New("invalid obfs_settings")
			}
			path := "/" + strings.TrimPrefix(obfs.Path, "/")
			node.Header, _ = json.Marshal(map[string]any{
				"type": "http", "request": map[string][]string{"path": {path}},
			})
		}
		return node, nil
	case "Trojan":
		node.EnableTLS = true
	case "V2ray", "Vmess", "Vless":
		node.EnableVless = c.EnableVless
		if s.Tls == nil || *s.Tls < 0 || *s.Tls > 2 || (*s.Tls == 2 && !node.EnableVless) {
			return nil, errors.New("invalid tls mode")
		}
		node.EnableTLS = *s.Tls != 0
		if node.EnableVless {
			// The controller currently builds only decryption=none.
			if s.Encryption != "" && s.Encryption != "none" {
				return nil, errors.New("unsupported VLESS encryption")
			}
			node.VlessFlow = s.VlessFlow
		}
	default:
		return nil, errors.New("unsupported node type")
	}

	var settings networkSettings
	if decodeSettings(s.NetworkSettings, &settings) != nil {
		return nil, errors.New("invalid networkSettings")
	}
	node.Path = settings.Path
	node.ServiceName = settings.ServiceName
	node.Authority = settings.Authority
	switch node.TransportProtocol {
	case "", "raw", "tcp":
		node.TransportProtocol = "tcp"
		if len(settings.Header) > 0 && string(settings.Header) != "null" && string(settings.Header) != "[]" {
			node.Header = settings.Header
		}
		if node.EnableVless && node.VlessFlow == "" {
			node.VlessFlow = c.VlessFlow
		}
	case "ws", "websocket", "httpupgrade", "xhttp", "splithttp":
		var headers struct{ Host string }
		if decodeSettings(settings.Headers, &headers) != nil {
			return nil, errors.New("invalid networkSettings.headers")
		}
		node.Host = settings.Host
		if node.Host == "" {
			node.Host = headers.Host
		}
	case "grpc", "kcp", "mkcp":
	default:
		return nil, errors.New("unsupported network")
	}

	if node.EnableVless && *s.Tls == 2 {
		switch node.TransportProtocol {
		case "tcp", "grpc", "xhttp", "splithttp":
		default:
			return nil, errors.New("unsupported REALITY network")
		}
		reality, err := parseReality(s.TlsSettings)
		if err != nil {
			return nil, err
		}
		node.EnableREALITY = true
		node.REALITYConfig = reality
	}
	return node, nil
}

func parseReality(raw json.RawMessage) (*api.REALITYConfig, error) {
	var r realitySettings
	if decodeSettings(raw, &r) != nil || r.Xver < 0 || r.Xver > 2 {
		return nil, errors.New("invalid REALITY tls_settings")
	}
	// Validate before passing secrets to Xray: its build errors include the
	// original private key and short ID on malformed input.
	key, err := base64.RawURLEncoding.DecodeString(r.PrivateKey)
	if err != nil || len(key) != 32 {
		return nil, errors.New("invalid REALITY private_key")
	}
	if _, err := hex.DecodeString(r.ShortId); err != nil || len(r.ShortId) > 16 {
		return nil, errors.New("invalid REALITY short_id")
	}
	sni := strings.TrimSpace(r.Sni)
	if sni == "" || strings.ContainsAny(sni, " \t\r\n/:\"\\") {
		return nil, errors.New("invalid REALITY server_name")
	}
	host := strings.TrimSpace(r.Dest)
	if host == "" {
		host = sni
	}
	port := 443
	if r.ServerPort != nil {
		port = int(*r.ServerPort)
	}
	// Preserve an explicit host:port; also handle bracketed and bare IPv6.
	if h, p, err := net.SplitHostPort(host); err == nil {
		host = h
		port, err = strconv.Atoi(p)
		if err != nil {
			return nil, errors.New("invalid REALITY dest port")
		}
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if host == "" || strings.ContainsAny(host, " \t\r\n/[]@\"\\") ||
		(strings.Contains(host, ":") && net.ParseIP(host) == nil) || port < 1 || port > 65535 {
		return nil, errors.New("invalid REALITY destination")
	}
	return &api.REALITYConfig{
		Dest:             net.JoinHostPort(host, strconv.Itoa(port)),
		ProxyProtocolVer: uint64(r.Xver),
		ServerNames:      []string{sni},
		PrivateKey:       r.PrivateKey,
		ShortIds:         []string{r.ShortId},
	}, nil
}

// GetNodeRule can also be called before the first successful config fetch.
func (c *APIClient) GetNodeRule() (*[]api.DetectRule, error) {
	c.nodeMu.Lock()
	defer c.nodeMu.Unlock()

	rules := slices.Clone(c.LocalRuleList)
	for i, r := range c.routes {
		if r.Action != "block" {
			continue
		}
		if len(r.Match) == 0 || slices.Contains(r.Match, "") {
			return nil, fmt.Errorf("empty block pattern in route %d", i)
		}
		pattern, err := regexp.Compile(strings.Join(r.Match, "|"))
		if err != nil {
			return nil, fmt.Errorf("invalid block pattern in route %d", i)
		}
		rules = append(rules, api.DetectRule{ID: int(r.Id), Pattern: pattern})
	}
	return &rules, nil
}
