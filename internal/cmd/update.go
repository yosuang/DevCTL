package cmd

import (
	"devctl/internal/update"

	"github.com/spf13/cobra"
)

func newUpdateCmd() *cobra.Command {
	coordinator := cfg.Coordinator
	var version string
	var sha256Hex string
	var checkOnly bool

	cmd := &cobra.Command{
		Use:          "update",
		Short:        "Update devctl from the coordinator",
		GroupID:      "tools",
		SilenceUsage: true,
		Args:         cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := update.Run(cmd.Context(), update.Options{
				Coordinator:    coordinator,
				ConfigDir:      cfg.ConfigDir,
				TargetVersion:  version,
				ExpectedSHA256: sha256Hex,
				CheckOnly:      checkOnly,
				Out:            cmd.OutOrStdout(),
			})
			return err
		},
	}
	cmd.Flags().StringVar(&coordinator, "coordinator", cfg.Coordinator, "coordinator origin")
	cmd.Flags().StringVar(&version, "version", "", "target version to install")
	cmd.Flags().StringVar(&sha256Hex, "sha256", "", "expected sha256 digest")
	cmd.Flags().BoolVar(&checkOnly, "check", false, "check for updates without installing")
	return cmd
}
