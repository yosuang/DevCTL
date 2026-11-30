package cmd

import (
	"devctl/internal/install"

	"github.com/spf13/cobra"
)

func newInstallCmd() *cobra.Command {
	coordinator := cfg.Coordinator
	var version string
	var sha256Hex string

	cmd := &cobra.Command{
		Use:          "install <mihomo|pi>",
		Short:        "Install a managed tool",
		GroupID:      "tools",
		SilenceUsage: true,
		Args:         cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, err := install.Run(cmd.Context(), install.Options{
				Coordinator:    coordinator,
				ConfigDir:      cfg.ConfigDir,
				Tool:           args[0],
				Version:        version,
				ExpectedSHA256: sha256Hex,
				Out:            cmd.OutOrStdout(),
			})
			return err
		},
	}
	cmd.Flags().StringVar(&coordinator, "coordinator", cfg.Coordinator, "coordinator origin")
	cmd.Flags().StringVar(&version, "version", "", "artifact version to install")
	cmd.Flags().StringVar(&sha256Hex, "sha256", "", "expected sha256 digest")
	return cmd
}
