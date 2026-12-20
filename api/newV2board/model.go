package newV2board

import (
	"bytes"
	"encoding/json"
	"strconv"
)

// UniProxy returns both JSON numbers and decimal strings (notably in
// tls_settings). Decode either without rounding fractional or large values.
type panelInt int

func (n *panelInt) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		*n = 0
		return nil
	}
	s := string(b)
	if b[0] == '"' {
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
	}
	i, err := strconv.Atoi(s)
	if err != nil {
		return err
	}
	*n = panelInt(i)
	return nil
}

// Laravel array casts serialize an empty associative array as [].
func decodeSettings(raw json.RawMessage, dst any) error {
	if len(raw) == 0 || (raw[0] == '[' && len(bytes.TrimSpace(raw[1:len(raw)-1])) == 0) {
		return nil
	}
	return json.Unmarshal(raw, dst)
}

type serverConfig struct {
	ServerPort      panelInt        `json:"server_port"`
	Routes          []route         `json:"routes"`
	Network         string          `json:"network"`
	NetworkSettings json.RawMessage `json:"networkSettings"`
	VlessFlow       string          `json:"flow"`
	Encryption      string          `json:"encryption"`
	Tls             *panelInt       `json:"tls"`
	TlsSettings     json.RawMessage `json:"tls_settings"`
	Cipher          string          `json:"cipher"`
	Obfs            string          `json:"obfs"`
	ObfsSettings    json.RawMessage `json:"obfs_settings"`
	ServerKey       string          `json:"server_key"`
}

type networkSettings struct {
	Path        string          `json:"path"`
	Host        string          `json:"host"`
	Headers     json.RawMessage `json:"headers"`
	ServiceName string          `json:"serviceName"`
	Authority   string          `json:"authority"`
	Header      json.RawMessage `json:"header"`
}

type realitySettings struct {
	ServerPort *panelInt `json:"server_port"`
	Dest       string    `json:"dest"`
	Xver       panelInt  `json:"xver"`
	Sni        string    `json:"server_name"`
	PrivateKey string    `json:"private_key"`
	ShortId    string    `json:"short_id"`
}

type route struct {
	Id          panelInt `json:"id"`
	Match       []string `json:"match"`
	Action      string   `json:"action"`
	ActionValue string   `json:"action_value"`
}

type user struct {
	Id          panelInt `json:"id"`
	Uuid        string   `json:"uuid"`
	SpeedLimit  panelInt `json:"speed_limit"`
	DeviceLimit panelInt `json:"device_limit"`
}

type AliveMap struct {
	Alive map[int]int `json:"alive"`
}
