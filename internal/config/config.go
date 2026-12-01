package config

import (
	"devctl/pkg/home"
	"fmt"
	"os"
	"path/filepath"

	"github.com/caarlos0/env/v11"
	"github.com/spf13/pflag"
)

const (
	AppName            = "devctl"
	DefaultCoordinator = "https://devctl.yosuang.dev"
)

type Config struct {
	Debug       bool   `env:"DEVCTL_DEBUG"`
	ConfigDir   string `env:"DEVCTL_CONFIG_DIR"`
	Coordinator string `env:"DEVCTL_COORDINATOR"`
}

func Init() *Config {
	cfg := &Config{}

	if err := env.Parse(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "warning: failed to parse env vars: %v\n", err)
	}

	if cfg.ConfigDir == "" {
		cfg.ConfigDir = defaultConfigDir()
	}
	if cfg.Coordinator == "" {
		cfg.Coordinator = DefaultCoordinator
	}

	return cfg
}

func (cfg *Config) AddFlags(fs *pflag.FlagSet) {
	fs.BoolVar(&cfg.Debug, "debug", cfg.Debug, "enable verbose output")
}

func (cfg *Config) AppsDir() string {
	return filepath.Join(cfg.ConfigDir, "apps")
}

func (cfg *Config) PersistDir() string {
	return filepath.Join(cfg.ConfigDir, "persist")
}

func (cfg *Config) LogDir() string {
	return filepath.Join(cfg.ConfigDir, "logs")
}

func defaultConfigDir() string {
	return filepath.Join(home.Dir(), "."+AppName)
}
