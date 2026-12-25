package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/keybase/go-keychain"
)

const keychainService = "passbolt4royal"

func keychainItem(fingerprint string) keychain.Item {
	it := keychain.NewItem()
	it.SetSecClass(keychain.SecClassGenericPassword)
	it.SetService(keychainService)
	it.SetAccount(fingerprint)
	return it
}

// saveKey кладёт приватный ключ в Связку ключей в том виде, в каком его выдал
// Passbolt, то есть зашифрованным парольной фразой.
func saveKey(fingerprint, armored string) error {
	if err := keychain.DeleteItem(keychainItem(fingerprint)); err != nil && err != keychain.ErrorItemNotFound {
		return err
	}
	it := keychainItem(fingerprint)
	it.SetLabel("Passbolt для Royal TSX")
	it.SetData([]byte(armored))
	it.SetSynchronizable(keychain.SynchronizableNo)
	it.SetAccessible(keychain.AccessibleWhenUnlockedThisDeviceOnly)
	return keychain.AddItem(it)
}

func loadKey(fingerprint string) (string, error) {
	q := keychainItem(fingerprint)
	q.SetMatchLimit(keychain.MatchLimitOne)
	q.SetReturnData(true)
	res, err := keychain.QueryItem(q)
	if err != nil {
		return "", err
	}
	if len(res) == 0 {
		return "", errors.New("ключ не найден, откройте Passbolt4Royal и настройте заново")
	}
	return string(res[0].Data), nil
}

type dialogPrompter struct{}

// Тексты передаются аргументами, а не вставляются в код AppleScript.
const dialogScript = `on run argv
	activate
	set isHidden to (item 2 of argv) is "hidden"
	set r to display dialog (item 1 of argv) with title "Passbolt для Royal" default answer "" hidden answer isHidden buttons {"Отмена", "Далее"} default button "Далее" cancel button "Отмена" giving up after 180
	if gave up of r then error number -128
	return text returned of r
end run`

func ask(ctx context.Context, text string, hidden bool) (string, error) {
	mode := "visible"
	if hidden {
		mode = "hidden"
	}
	return osascript(ctx, dialogScript, text, mode)
}

func osascript(ctx context.Context, script string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "/usr/bin/osascript", append([]string{"-e", script}, args...)...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil {
		if strings.Contains(stderr.String(), "-128") {
			return "", errCancelled
		}
		return "", fmt.Errorf("не удалось показать окно: %s", strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSuffix(string(out), "\n"), nil
}

func withNote(note, text string) string {
	if note == "" {
		return text
	}
	return note + "\n\n" + text
}

func (dialogPrompter) Passphrase(ctx context.Context, server, note string) (string, error) {
	return ask(ctx, withNote(note, "Парольная фраза ключа Passbolt\n"+server), true)
}

func (dialogPrompter) TOTP(ctx context.Context, server, note string) (string, error) {
	return ask(ctx, withNote(note, "Код из приложения-аутентификатора\n"+server), false)
}
