// passbolt4royal отдаёт записи Passbolt динамической папке Royal TSX.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

const usage = `Использование:
  passbolt4royal list        список записей (отвечает только Royal TSX)
  passbolt4royal get ID      логин и пароль записи (отвечает только Royal TSX)
  passbolt4royal lock        забыть ключ и сессию
Настройка: откройте приложение Passbolt4Royal.`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "Passbolt:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	dir, err := ensureBaseDir()
	if err != nil {
		return err
	}
	if len(args) == 0 {
		app := bundlePath()
		if app == "" {
			return errors.New(usage)
		}
		err := runInstaller(dir, app)
		if err != nil && !errors.Is(err, errCancelled) {
			_, _ = button(context.Background(), "Не получилось: "+err.Error(), "Закрыть")
		}
		return err
	}
	switch {
	case args[0] == "list" && len(args) == 1:
		return printCall(dir, request{Op: "list"})
	case args[0] == "get" && len(args) == 2:
		return printCall(dir, request{Op: "get", ID: args[1]})
	case args[0] == "lock" && len(args) == 1:
		return lockAgent(dir)
	case args[0] == "agent" && len(args) == 1:
		policy, err := newCallerPolicy()
		if err != nil {
			return err
		}
		return runAgent(dir, dialogPrompter{}, loadKey, policy.allow)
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
