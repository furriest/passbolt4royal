// passbolt4royal отдаёт записи Passbolt динамической папке Royal TSX.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ProtonMail/gopenpgp/v3/crypto"
	"github.com/passbolt/go-passbolt/api"
)

const usage = `Использование:
  passbolt4royal setup --server https://passbolt.example.com --key ключ.asc
  passbolt4royal list        список записей для Royal (без паролей)
  passbolt4royal get ID      логин и пароль одной записи
  passbolt4royal lock        забыть ключ и сессию`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "Passbolt:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	dir, err := ensureBaseDir()
	if err != nil {
		return err
	}
	switch {
	case args[0] == "setup":
		return setup(dir, args[1:])
	case args[0] == "list" && len(args) == 1:
		return printCall(dir, request{Op: "list"})
	case args[0] == "get" && len(args) == 2:
		return printCall(dir, request{Op: "get", ID: args[1]})
	case args[0] == "lock" && len(args) == 1:
		if _, err := call(dir, request{Op: "lock"}); err != nil && !errors.Is(err, errAgentDown) {
			return err
		}
		return nil
	case args[0] == "agent" && len(args) == 1:
		return runAgent(dir, dialogPrompter{}, loadKey)
	}
	return errors.New(usage)
}

func printCall(dir string, req request) error {
	data, err := callStarting(dir, req)
	if err != nil {
		return err
	}
	_, err = fmt.Println(string(data))
	return err
}

func setup(dir string, args []string) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	server := fs.String("server", "", "адрес сервера Passbolt")
	keyPath := fs.String("key", "", "файл приватного ключа, выгруженный из Passbolt")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *server == "" || *keyPath == "" {
		return errors.New("нужны оба параметра: --server и --key")
	}
	addr, err := normalizeServer(*server)
	if err != nil {
		return err
	}
	armored, err := os.ReadFile(*keyPath)
	if err != nil {
		return err
	}
	fingerprint, err := checkPrivateKey(string(armored))
	if err != nil {
		return err
	}

	c, err := api.NewClient(&http.Client{Timeout: 30 * time.Second}, userAgent, addr, "", "")
	if err != nil {
		return err
	}
	serverKey, serverFP, err := c.GetPublicKey(context.Background())
	if err != nil {
		return fmt.Errorf("не удалось получить ключ сервера: %w", err)
	}
	fmt.Printf("Сервер:             %s\nОтпечаток сервера:  %s\nОтпечаток ключа:    %s\n\n", addr, strings.ToUpper(serverFP), strings.ToUpper(fingerprint))
	fmt.Print("Отпечаток сервера верный? [y/N] ")
	answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" && a != "д" && a != "да" {
		return errors.New("настройка отменена, ничего не сохранено")
	}

	if err := saveKey(fingerprint, string(armored)); err != nil {
		return fmt.Errorf("не удалось сохранить ключ в Связку ключей: %w", err)
	}
	cfg := &Config{Server: addr, KeyFingerprint: fingerprint, ServerKey: serverKey, AutoLockMinutes: defaultAutoLockMinutes}
	if err := saveConfig(dir, cfg); err != nil {
		return err
	}
	// Работающий агент держит прежние настройки.
	if _, err := call(dir, request{Op: "lock"}); err != nil && !errors.Is(err, errAgentDown) {
		return err
	}
	fmt.Println("Готово. Ключ сохранён в Связке ключей.")
	return nil
}

func checkPrivateKey(armored string) (string, error) {
	k, err := crypto.NewKeyFromArmored(armored)
	if err != nil {
		return "", fmt.Errorf("это не ключ OpenPGP в текстовом формате: %w", err)
	}
	if !k.IsPrivate() {
		return "", errors.New("в файле публичный ключ, а нужен приватный")
	}
	locked, err := k.IsLocked()
	if err != nil {
		return "", err
	}
	if !locked {
		return "", errors.New("ключ не защищён парольной фразой, сохранять его небезопасно")
	}
	return k.GetFingerprint(), nil
}
