package cmd

import (
	"os"
	"strings"
	"testing"
)

func TestOfflinePreflight(t *testing.T) {
	file := t.TempDir() + "/test.yml"
	good := "Nodes:\n  - PanelType: NewV2board\n    ApiConfig: {ApiHost: 'https://example.invalid', NodeID: 1, NodeType: V2ray, ApiKey: test-only}\n"
	for i, s := range []string{good, "Nodes: []", strings.Replace(good, "NodeID: 1", "NodeID: 0", 1), strings.Replace(good, "https://", "file://", 1), strings.Replace(good, "NodeID: 1", "NodeID: test-only", 1)} {
		if err := os.WriteFile(file, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := readConfig(file)
		if (err == nil) != (i == 0) || err != nil && strings.Contains(err.Error(), "test-only") {
			t.Fatalf("case %d", i)
		}
	}
}
