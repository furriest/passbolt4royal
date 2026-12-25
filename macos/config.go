package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Config хранится на диске открытым текстом, поэтому секретов в нём нет.
type Config struct {
	Server         string `json:"server"`
	KeyFingerprint string `json:"key_fingerprint"`
	// KeyRef — имя записи с ключом в Связке ключей.
	KeyRef string `json:"key_ref"`
	// ServerKey — публичный ключ сервера, подтверждённый при настройке.
	ServerKey       string `json:"server_key"`
	AutoLockMinutes int    `json:"auto_lock_minutes"`
}

const defaultAutoLockMinutes = 480

// baseDir — каталог с конфигурацией, сокетом и журналом.
func baseDir() (string, error) {
	if d := os.Getenv("PASSBOLT4ROYAL_HOME"); d != "" {
		return d, nil
	}
	d, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "passbolt4royal"), nil
}

// ensureBaseDir создаёт каталог и закрывает его от других пользователей:
// от этого зависит, кто может обратиться к сокету агента.
func ensureBaseDir() (string, error) {
	d, err := baseDir()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(d, 0o700); err != nil {
		return "", err
	}
	return d, os.Chmod(d, 0o700)
}

func loadConfig(dir string) (*Config, error) {
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("плагин не настроен: откройте приложение Passbolt4Royal")
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("config.json повреждён: %w", err)
	}
	if c.AutoLockMinutes <= 0 {
		c.AutoLockMinutes = defaultAutoLockMinutes
	}
	if c.KeyRef == "" { // настройки самой первой версии
		c.KeyRef = c.KeyFingerprint
	}
	return &c, nil
}

func saveConfig(dir string, c *Config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "config.json.tmp")
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "config.json"))
}

// normalizeServer требует HTTPS; HTTP допустим только для локального адреса.
func normalizeServer(s string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil {
		return "", err
	}
	h := u.Hostname()
	local := h == "localhost" || h == "127.0.0.1" || h == "::1"
	if h == "" || (u.Scheme != "https" && !(u.Scheme == "http" && local)) {
		return "", errors.New("адрес сервера должен начинаться с https://")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("в адресе сервера не должно быть логина, параметров и якоря")
	}
	return strings.TrimRight(u.String(), "/"), nil
}
