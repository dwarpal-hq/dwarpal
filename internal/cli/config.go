package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Config is the CLI's saved login.
type Config struct {
	Server string `json:"server"`
	Token  string `json:"token"`
}

// ConfigStore loads and saves the CLI config.
type ConfigStore interface {
	Load() (Config, error)
	Save(Config) error
}

// FileConfig stores the config as JSON at Path with mode 0600.
type FileConfig struct {
	Path string
}

// DefaultConfigPath is ~/.config/dwarpal/config.json (or the OS equivalent).
func DefaultConfigPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "dwarpal", "config.json"), nil
}

// ErrNotLoggedIn means no config was saved yet.
var ErrNotLoggedIn = errors.New("not logged in: run `dwarpal login --server URL --token TOKEN`")

// Load reads the config.
func (f FileConfig) Load() (Config, error) {
	b, err := os.ReadFile(f.Path)
	if errors.Is(err, os.ErrNotExist) {
		return Config{}, ErrNotLoggedIn
	}
	if err != nil {
		return Config{}, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return Config{}, fmt.Errorf("%s: %w", f.Path, err)
	}
	return c, nil
}

// Save writes the config.
func (f FileConfig) Save(c Config) error {
	if err := os.MkdirAll(filepath.Dir(f.Path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(f.Path, b, 0o600)
}
