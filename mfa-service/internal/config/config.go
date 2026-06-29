package config

import (
	"fmt"
	"os"
)

type Config struct {
	ListenAddr string
	DBDSN      string
	RedisAddr  string
	RedisPass  string
	MasterKey  string
	VaultAddr  string
	VaultToken string
	AppName    string
	TOTPWindow int
}

func Load() (*Config, error) {
	masterKey := os.Getenv("MASTER_KEY")
	if len(masterKey) < 32 {
		return nil, fmt.Errorf("MASTER_KEY must be at least 32 characters")
	}
	cfg := &Config{
		ListenAddr: getEnv("LISTEN_ADDR", ":8080"),
		DBDSN:      requireEnv("DB_DSN"),
		RedisAddr:  getEnv("REDIS_ADDR", "localhost:6379"),
		RedisPass:  os.Getenv("REDIS_PASS"),
		MasterKey:  masterKey,
		VaultAddr:  os.Getenv("VAULT_ADDR"),
		VaultToken: os.Getenv("VAULT_TOKEN"),
		AppName:    getEnv("APP_NAME", "MFA-Service"),
		TOTPWindow: 1,
	}
	return cfg, nil
}

func getEnv(key, defaultVal string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return defaultVal
}

func requireEnv(key string) string {
	v := os.Getenv(key)
	if v == "" {
		panic(fmt.Sprintf("required env var %s is not set", key))
	}
	return v
}
