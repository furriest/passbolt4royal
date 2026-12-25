package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/ProtonMail/gopenpgp/v3/crypto"
	"github.com/google/uuid"
	"github.com/passbolt/go-passbolt/api"
	"github.com/passbolt/go-passbolt/helper"
)

const (
	userAgent   = "passbolt4royal"
	maxAttempts = 3
)

var (
	errCancelled = errors.New("вход в Passbolt отменён")
	totpRe       = regexp.MustCompile(`^\d{6,8}$`)
)

// Prompter спрашивает у пользователя секреты. note — текст об ошибке
// предыдущей попытки, может быть пустым.
type Prompter interface {
	Passphrase(ctx context.Context, server, note string) (string, error)
	TOTP(ctx context.Context, server, note string) (string, error)
}

// Session держит вход в Passbolt. Все операции выполняются по очереди, поэтому
// несколько одновременных подключений вызывают только одно окно входа.
type Session struct {
	cfg     *Config
	loadKey func(fingerprint string) (string, error)
	prompt  Prompter

	mu          sync.Mutex
	client      *api.Client
	cancelledAt time.Time
}

// run выполняет op в активной сессии. Если сервер уже завершил сессию, вход
// повторяется один раз, при этом нужен только код TOTP: ключ ещё в памяти.
func (s *Session) run(ctx context.Context, op func(*api.Client) error) (err error) {
	started := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	// Запрос ждал в очереди, пока пользователь закрывал окно: второе не нужно.
	if s.cancelledAt.After(started) {
		return errCancelled
	}
	defer func() {
		if errors.Is(err, errCancelled) {
			s.cancelledAt = time.Now()
			err = errCancelled // без технической цепочки в сообщении Royal
		}
	}()

	if s.client == nil {
		if err := s.unlock(ctx); err != nil {
			return err
		}
	}
	err = op(s.client)
	if err == nil || !isAuthError(err) || s.client.CheckSession(ctx) {
		return err
	}
	if err := s.login(ctx, s.client); err != nil {
		return err
	}
	return op(s.client)
}

func isAuthError(err error) bool {
	var e *api.APIError
	return errors.As(err, &e) && (e.StatusCode == http.StatusUnauthorized || e.StatusCode == http.StatusForbidden)
}

// unlock спрашивает парольную фразу и входит с новым клиентом.
func (s *Session) unlock(ctx context.Context) error {
	armored, err := s.loadKey(s.cfg.KeyFingerprint)
	if err != nil {
		return fmt.Errorf("не удалось прочитать ключ из Связки ключей: %w", err)
	}
	note := ""
	for range maxAttempts {
		pass, err := s.prompt.Passphrase(ctx, s.cfg.Server, note)
		if err != nil {
			return err
		}
		c, err := api.NewClient(&http.Client{Timeout: 30 * time.Second}, userAgent, s.cfg.Server, armored, pass)
		if err != nil {
			note = "Неверная парольная фраза."
			continue
		}
		c.MFACallback = s.answerMFA
		if err := s.login(ctx, c); err != nil {
			return err
		}
		s.client = c
		return nil
	}
	return errors.New("парольная фраза введена неверно несколько раз")
}

func (s *Session) login(ctx context.Context, c *api.Client) error {
	if err := verifyServer(ctx, c, s.cfg.ServerKey); err != nil {
		return err
	}
	if err := c.Login(ctx); err != nil {
		return fmt.Errorf("вход в Passbolt не удался: %w", err)
	}
	return nil
}

// verifyServer проверяет, что сервер владеет ключом, подтверждённым при настройке.
func verifyServer(ctx context.Context, c *api.Client, pinned string) error {
	want, err := crypto.NewKeyFromArmored(pinned)
	if err != nil {
		return fmt.Errorf("ключ сервера в настройках повреждён: %w", err)
	}
	_, got, err := c.GetPublicKey(ctx)
	if err != nil {
		return fmt.Errorf("сервер Passbolt недоступен: %w", err)
	}
	if !strings.EqualFold(got, want.GetFingerprint()) {
		return fmt.Errorf("ключ сервера Passbolt изменился (отпечаток %s). Вход остановлен. Если ключ сменил администратор, откройте Passbolt4Royal и настройте заново", got)
	}
	token := "gpgauthv1.3.0|36|" + uuid.NewString() + "|gpgauthv1.3.0"
	enc, err := c.EncryptMessageWithPublicKey(pinned, token)
	if err != nil {
		return err
	}
	if err := c.VerifyServer(ctx, token, enc); err != nil {
		return fmt.Errorf("сервер не прошёл проверку подлинности: %w", err)
	}
	return nil
}

func (s *Session) answerMFA(ctx context.Context, c *api.Client, res *api.APIResponse) (http.Cookie, error) {
	var ch struct {
		Providers map[string]json.RawMessage `json:"providers"`
	}
	// Без провайдеров PHP отдаёт пустой массив вместо объекта, это тоже «нет TOTP».
	_ = json.Unmarshal(res.Body, &ch)
	if _, ok := ch.Providers["totp"]; !ok {
		return http.Cookie{}, errors.New("сервер требует второй фактор, но TOTP для учётной записи не включён; другие способы не поддерживаются")
	}
	note := ""
	for range maxAttempts {
		code, err := s.prompt.TOTP(ctx, s.cfg.Server, note)
		if err != nil {
			return http.Cookie{}, err
		}
		code = strings.Join(strings.Fields(code), "")
		if !totpRe.MatchString(code) {
			note = "Код должен состоять из 6 цифр."
			continue
		}
		raw, _, err := c.DoCustomRequestAndReturnRawResponseV5(ctx, "POST", "mfa/verify/totp.json", api.MFAChallengeResponse{TOTP: code}, nil)
		var apiErr *api.APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode >= 400 && apiErr.StatusCode < 500 {
			note = "Сервер не принял код. Введите новый."
			continue
		}
		if err != nil {
			return http.Cookie{}, err
		}
		for _, k := range raw.Cookies() {
			if k.Name == "passbolt_mfa" {
				return *k, nil
			}
		}
		return http.Cookie{}, errors.New("сервер принял код, но не вернул cookie второго фактора")
	}
	return http.Cookie{}, errors.New("код TOTP введён неверно несколько раз")
}

// Entry — запись Passbolt без пароля.
type Entry struct {
	ID, Name, Username, URI, FolderID string
}

type listResult struct {
	entries []Entry
	folders []api.Folder
	// skipped — сколько записей не удалось расшифровать.
	skipped int
}

func (s *Session) List(ctx context.Context) (*listResult, error) {
	var out *listResult
	err := s.run(ctx, func(c *api.Client) error {
		out = &listResult{}
		types, err := c.GetResourceTypes(ctx, nil)
		if err != nil {
			return fmt.Errorf("типы записей: %w", err)
		}
		byID := make(map[string]api.ResourceType, len(types))
		for _, t := range types {
			byID[t.ID] = t
		}
		resources, err := c.GetResources(ctx, nil)
		if err != nil {
			return fmt.Errorf("список записей: %w", err)
		}
		for _, r := range resources {
			t, ok := byID[r.ResourceTypeID]
			if !ok {
				out.skipped++
				continue
			}
			// Заметки и отдельные TOTP для подключения бесполезны.
			if !t.IsSecretString() && !t.HasSecretField("password") {
				continue
			}
			_, name, user, uri, _, _, err := helper.GetResourceFromDataWithOptions(c, r, api.Secret{}, t, false)
			if err != nil {
				out.skipped++
				continue
			}
			out.entries = append(out.entries, Entry{r.ID, name, user, uri, r.FolderParentID})
		}
		out.folders, err = c.GetFolders(ctx, nil)
		var apiErr *api.APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
			return nil // плагин папок на сервере выключен
		}
		if err != nil {
			return fmt.Errorf("список папок: %w", err)
		}
		return nil
	})
	return out, err
}

func (s *Session) Get(ctx context.Context, id string) (username, password string, err error) {
	if err := uuid.Validate(id); err != nil || len(id) != 36 {
		return "", "", errors.New("некорректный ID записи Passbolt")
	}
	err = s.run(ctx, func(c *api.Client) error {
		var err error
		_, _, username, _, password, _, err = helper.GetResource(ctx, c, id)
		return err
	})
	return username, password, err
}
