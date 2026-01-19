package main

import (
	"fmt"
	"io"
	"os"

	"github.com/BurntSushi/toml"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func (k *Key) UnmarshalText(text []byte) error {
	key, err := wgtypes.ParseKey(string(text))
	if err != nil {
		return fmt.Errorf("invalid wireguard public key: %w", err)
	}
	*k = Key(key)
	return nil
}

type Config struct {
	Device      string `toml:"device"`
	MasterPort  int `toml:"master_port"`
	Peers       map[string]Key `toml:"peers"`
}

func LoadConfig(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}

	var cfg Config
	if _, err := toml.Decode(string(data), &cfg); err != nil {
		return nil, fmt.Errorf("failed to decode config: %w", err)
	}

	return &cfg, nil
}
