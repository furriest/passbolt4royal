package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/passbolt/go-passbolt/api"
)

const installedApp = "/Applications/Passbolt4Royal.app"

// bundlePath возвращает путь к .app, если программа запущена из него.
func bundlePath() string {
	self, err := os.Executable()
	if err != nil {
		return ""
	}
	if app, ok := strings.CutSuffix(filepath.Dir(self), "/Contents/MacOS"); ok && strings.HasSuffix(app, ".app") {
		return app
	}
	return ""
}

// runInstaller — то, что видит пользователь, открыв приложение.
func runInstaller(dir, app string) error {
	ctx := context.Background()
	if app != installedApp {
		return moveToApplications(ctx, dir, app)
	}
	if cfg, err := loadConfig(dir); err == nil {
		b, err := button(ctx, "Passbolt подключён: "+cfg.Server+"\n\nПароли запрашивает только Royal TSX.", "Настроить заново", "Заблокировать", "Готово")
		if err != nil || b == "Готово" {
			return err
		}
		if b == "Заблокировать" {
			return lockAgent(dir)
		}
	}
	if err := configure(ctx, dir); err != nil {
		return err
	}
	return addToRoyal(ctx, app)
}

// moveToApplications ставит приложение туда, где его ждёт скрипт Royal.
func moveToApplications(ctx context.Context, dir, app string) error {
	if _, err := button(ctx, "Установить Passbolt4Royal в папку «Программы»?", "Отмена", "Установить"); err != nil {
		return err
	}
	tmp := installedApp + ".new"
	if err := os.RemoveAll(tmp); err != nil {
		return err
	}
	// Запуск этой копии пользователь уже разрешил. Без --noqtn macOS запустит
	// установленную копию из временного каталога, и Royal её не найдёт.
	if out, err := exec.Command("/usr/bin/ditto", "--noqtn", app, tmp).CombinedOutput(); err != nil {
		return fmt.Errorf("не удалось скопировать приложение: %s", strings.TrimSpace(string(out)))
	}
	if err := os.RemoveAll(installedApp); err != nil {
		return err
	}
	if err := os.Rename(tmp, installedApp); err != nil {
		return err
	}
	// Агент прежней версии не признает новую программу своей.
	if err := lockAgent(dir); err != nil {
		return err
	}
	return exec.Command("/usr/bin/open", "-n", installedApp).Run()
}

func configure(ctx context.Context, dir string) error {
	addr, serverKey, serverFP, err := askServer(ctx)
	if err != nil {
		return err
	}
	armored, fingerprint, err := askKey(ctx)
	if err != nil {
		return err
	}
	if _, err := button(ctx, "Сверьте отпечаток ключа сервера с тем, что показывает Passbolt или администратор:\n\n"+
		addr+"\n"+groupFingerprint(serverFP), "Отмена", "Отпечаток верный"); err != nil {
		return err
	}
	old, _ := loadConfig(dir) // nil при первой настройке
	ref := newKeyRef(fingerprint)
	if err := saveKey(ref, armored); err != nil {
		return fmt.Errorf("не удалось сохранить ключ в Связку ключей: %w", err)
	}
	if err := saveConfig(dir, &Config{Server: addr, KeyFingerprint: fingerprint, KeyRef: ref, ServerKey: serverKey, AutoLockMinutes: defaultAutoLockMinutes}); err != nil {
		return err
	}
	if old != nil {
		// Чужую запись удалить не получится; ключ в ней зашифрован, это не помеха.
		_ = deleteKey(old.KeyRef)
	}
	if err := lockAgent(dir); err != nil { // прежний агент держит старые настройки
		return err
	}
	data, err := callStarting(dir, request{Op: "unlock"})
	if err != nil {
		return err
	}
	var n int
	if err := json.Unmarshal(data, &n); err != nil {
		return err
	}
	_, err = button(ctx, fmt.Sprintf("Вход выполнен. Доступно записей: %d.\n\nТеперь файл ключа можно удалить, если он не нужен как резервная копия.", n), "Продолжить")
	return err
}

func askServer(ctx context.Context) (addr, key, fingerprint string, err error) {
	note := ""
	for {
		in, err := ask(ctx, withNote(note, "Адрес сервера Passbolt, например https://passbolt.example.com"), false)
		if err != nil {
			return "", "", "", err
		}
		addr, err := normalizeServer(in)
		if err != nil {
			note = "Ошибка: " + err.Error() + "."
			continue
		}
		c, err := api.NewClient(&http.Client{Timeout: 30 * time.Second}, userAgent, addr, "", "")
		if err != nil {
			return "", "", "", err
		}
		key, fp, err := c.GetPublicKey(ctx)
		if err != nil {
			note = "Сервер не ответил как Passbolt: " + err.Error()
			continue
		}
		return addr, key, fp, nil
	}
}

func askKey(ctx context.Context) (armored, fingerprint string, err error) {
	note := ""
	for {
		path, err := osascript(ctx, `on run argv
	activate
	return POSIX path of (choose file with prompt (item 1 of argv))
end run`, withNote(note, "Выберите приватный ключ. Его можно скачать в профиле Passbolt, в разделе с ключами."))
		if err != nil {
			return "", "", err
		}
		b, err := os.ReadFile(path)
		if err == nil {
			fingerprint, err = checkPrivateKey(string(b))
		}
		if err != nil {
			note = "Файл не подошёл: " + err.Error() + "."
			continue
		}
		return string(b), fingerprint, nil
	}
}

func addToRoyal(ctx context.Context, app string) error {
	b, err := button(ctx, "Добавить папку Passbolt в Royal TSX?\n\nВ Royal откроется новый документ с этой папкой:\n1. Сохраните его в любое место, например в «Документы».\n2. Выберите Reload в меню папки Passbolt.\n\nЕсли такая папка у вас уже есть, пропустите этот шаг.", "Пропустить", "Добавить")
	if err != nil || b == "Пропустить" {
		return err
	}
	// Копия нужна, чтобы Royal не держал открытым файл внутри приложения.
	tmp, err := os.MkdirTemp("", "passbolt4royal")
	if err != nil {
		return err
	}
	doc := filepath.Join(tmp, "Passbolt.rjson")
	data, err := os.ReadFile(filepath.Join(app, "Contents/Resources/Passbolt.rjson"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(doc, data, 0o600); err != nil {
		return err
	}
	if out, err := exec.Command("/usr/bin/open", "-b", "com.lemonmojo.RoyalTSX.App", doc).CombinedOutput(); err != nil {
		return fmt.Errorf("не удалось открыть Royal TSX: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func lockAgent(dir string) error {
	if _, err := call(dir, request{Op: "lock"}); err != nil {
		if errors.Is(err, errAgentDown) {
			return nil
		}
		return err
	}
	for range 40 {
		if _, err := call(dir, request{Op: "ping"}); errors.Is(err, errAgentDown) {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return errors.New("фоновый процесс не завершился")
}

func groupFingerprint(fp string) string {
	var b strings.Builder
	for i, r := range strings.ToUpper(fp) {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// button показывает сообщение; последняя кнопка выбрана по умолчанию, «Отмена» отменяет.
func button(ctx context.Context, text string, buttons ...string) (string, error) {
	return osascript(ctx, `on run argv
	activate
	set b to rest of argv
	set r to button returned of (display dialog (item 1 of argv) with title "Passbolt для Royal" buttons b default button (count of b))
	if r is "Отмена" then error number -128
	return r
end run`, append([]string{text}, buttons...)...)
}
