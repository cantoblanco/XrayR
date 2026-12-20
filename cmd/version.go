package cmd

import (
	"fmt"
	"runtime"
	"runtime/debug"

	"github.com/spf13/cobra"
)

var (
	version  = "0.10.0-rc.1"
	codename = "XrayR"
	intro    = "A Xray backend that supports many panels"
)

func init() {
	rootCmd.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "Print current version of XrayR",
		Run: func(cmd *cobra.Command, args []string) {
			showVersion()
		},
	})
}

func showVersion() {
	fmt.Printf("%s %s (%s)\n", codename, version, intro)
	if info, ok := debug.ReadBuildInfo(); ok {
		fmt.Println("Go:", runtime.Version())
		for _, d := range info.Deps {
			if d.Path == "github.com/xtls/xray-core" {
				fmt.Println("Xray-core:", d.Version)
			}
		}
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" {
				fmt.Println("Revision:", s.Value)
			}
		}
	}
}
