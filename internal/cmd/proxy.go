package cmd

import (
	"errors"

	"devctl/internal/proxy"

	"github.com/spf13/cobra"
)

// newProxyCmd adds start, status, and stop subcommands under the tools group.
// Neither this command nor its children set PersistentPreRun or PersistentPreRunE,
// so the root logger hook remains intact.
func newProxyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:          "proxy",
		Short:        "Run the local proxy",
		GroupID:      "tools",
		SilenceUsage: true,
		Args:         cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	cmd.AddCommand(newProxyStartCmd(), newProxyStatusCmd(), newProxyStopCmd())
	return cmd
}

func newProxyStartCmd() *cobra.Command {
	var (
		direct      bool
		tunFlag     string
		noTUN       bool
		port        int
		coordinator = cfg.Coordinator
		core        string
	)

	cmd := &cobra.Command{
		Use:          "start",
		Short:        "Start the local Mihomo proxy",
		SilenceUsage: true,
		Args:         cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if noTUN && cmd.Flags().Changed("tun") && tunFlag == string(proxy.TUNRequire) {
				return errors.New("cannot combine --no-tun and --tun=require")
			}
			tunMode := proxy.TUNMode(tunFlag)
			if noTUN {
				tunMode = proxy.TUNOff
			}
			return proxy.Start(cmd.Context(), proxy.StartOptions{
				Coordinator: coordinator,
				ConfigDir:   cfg.ConfigDir,
				CorePath:    core,
				Port:        port,
				TUN:         tunMode,
				Direct:      direct,
				In:          cmd.InOrStdin(),
				Out:         cmd.OutOrStdout(),
			})
		},
	}

	flags := cmd.Flags()
	flags.BoolVar(&direct, "direct", false, "read proxy URI or YAML directly from stdin instead of QR pairing")
	flags.StringVar(&tunFlag, "tun", string(proxy.TUNAuto), "TUN mode: auto or require")
	flags.BoolVar(&noTUN, "no-tun", false, "disable TUN mode and run loopback mixed-port only")
	flags.IntVar(&port, "port", 7890, "starting loopback mixed-port (auto-increments if busy)")
	flags.StringVar(&coordinator, "coordinator", cfg.Coordinator, "coordinator origin")
	flags.StringVar(&core, "core", "", "path to mihomo core executable (overrides managed install)")
	return cmd
}

func newProxyStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:          "status",
		Short:        "Show local proxy status",
		SilenceUsage: true,
		Args:         cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return proxy.Status(cmd.Context(), cfg.ConfigDir, cmd.OutOrStdout())
		},
	}
}

func newProxyStopCmd() *cobra.Command {
	return &cobra.Command{
		Use:          "stop",
		Short:        "Stop the local proxy",
		SilenceUsage: true,
		Args:         cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return proxy.Stop(cmd.Context(), cfg.ConfigDir, cmd.OutOrStdout())
		},
	}
}
