package cmd

import (
	"errors"
	"fmt"
	"github.com/cantoblanco/wyx2685-XrayR/panel"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"net/url"
	"strings"
)

// Static preflight only. Never contact a panel, provision certificates, or open listeners.
func readConfig(file string) (*panel.Config, error) {
	v := viper.New()
	if file == "" {
		file = "config.yml"
	}
	v.SetConfigFile(file)
	if v.ReadInConfig() != nil {
		return nil, errors.New("cannot read or parse node configuration")
	}
	c := new(panel.Config)
	if v.Unmarshal(c) != nil {
		return nil, errors.New("invalid configuration field type")
	}
	if len(c.NodesConfig) == 0 {
		return nil, errors.New("no nodes configured")
	}
	for i, n := range c.NodesConfig {
		if n == nil || n.ApiConfig == nil {
			return nil, fmt.Errorf("node %d: missing ApiConfig", i+1)
		}
		switch n.PanelType {
		case "SSpanel", "NewV2board", "V2board", "PMpanel", "Proxypanel", "V2RaySocks", "GoV2Panel", "BunPanel":
		default:
			return nil, fmt.Errorf("node %d: unsupported PanelType", i+1)
		}
		a := n.ApiConfig
		u, err := url.Parse(a.APIHost)
		if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("node %d: invalid ApiHost", i+1)
		}
		if a.NodeID <= 0 || strings.TrimSpace(a.Key) == "" || a.NodeType == "" || a.Timeout < 0 {
			return nil, fmt.Errorf("node %d: invalid NodeID, NodeType, ApiKey or Timeout", i+1)
		}
		if n.ControllerConfig != nil && n.ControllerConfig.UpdatePeriodic < 0 {
			return nil, fmt.Errorf("node %d: invalid UpdatePeriodic", i+1)
		}
	}
	return c, nil
}
func init() {
	rootCmd.AddCommand(&cobra.Command{Use: "check", Short: "Validate local node settings without network access", Args: cobra.NoArgs, SilenceUsage: true, RunE: func(cmd *cobra.Command, args []string) error {
		c, err := readConfig(cfgFile)
		if err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Static configuration OK: %d node(s)\n", len(c.NodesConfig))
		return nil
	}})
}
