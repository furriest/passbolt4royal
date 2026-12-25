package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProtonMail/gopenpgp/v3/crypto"
	"github.com/passbolt/go-passbolt/api"
)

// Тестовый бинарник, запущенный с аргументом agent, ведёт себя как настоящий
// агент, но без окон и Связки ключей.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "agent" {
		dir := os.Getenv("PASSBOLT4ROYAL_HOME")
		err := runAgent(dir, &fakePrompt{pass: []string{testPass}, codes: []string{testCode}}, func(string) (string, error) {
			b, err := os.ReadFile(filepath.Join(dir, "key"))
			return string(b), err
		}, func(net.Conn, string) error { return nil })
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "peer" {
		c := must(net.Dial("unix", os.Args[2]))
		_, _ = c.Read(make([]byte, 1)) // ждёт, пока его проверят
		return
	}
	os.Exit(m.Run())
}

// fakePrompt отвечает по очереди; последний ответ повторяется, "" означает отмену.
type fakePrompt struct {
	mu           sync.Mutex
	pass, codes  []string
	nPass, nCode int
	notes        []string
	delay        time.Duration
}

func (f *fakePrompt) next(list []string, n *int, note string) (string, error) {
	time.Sleep(f.delay)
	f.mu.Lock()
	defer f.mu.Unlock()
	v := list[min(*n, len(list)-1)]
	*n++
	f.notes = append(f.notes, note)
	if v == "" {
		return "", errCancelled
	}
	return v, nil
}
func (f *fakePrompt) Passphrase(_ context.Context, _, note string) (string, error) {
	return f.next(f.pass, &f.nPass, note)
}
func (f *fakePrompt) TOTP(_ context.Context, _, note string) (string, error) {
	return f.next(f.codes, &f.nCode, note)
}

func setupSession(t *testing.T, p *fakePrompt) (*mockPassbolt, *Session) {
	t.Parallel()
	m := newMock(t)
	return m, &Session{cfg: m.config(), prompt: p, loadKey: func(string) (string, error) { return m.userArmor, nil }}
}

func good() *fakePrompt { return &fakePrompt{pass: []string{testPass}, codes: []string{testCode}} }

func TestListAndGetWithOneLogin(t *testing.T) {
	p := good()
	m, s := setupSession(t, p)
	r, err := s.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(buildDocument(r.entries, r.folders))
	want := `{"Objects":[{"Type":"Folder","Name":"Prod","ID":"` + folderA + `","Objects":[{"Type":"Folder","Name":"DB","ID":"` + folderB + `","Objects":[{"Type":"DynamicCredential","Name":"db","ID":"` + idV4 + `","URL":"ssh://db"}]}]},{"Type":"DynamicCredential","Name":"web","ID":"` + idV5 + `","URL":"https://web"}]}`
	if string(b) != want || r.skipped != 0 {
		t.Fatalf("skipped=%d\n got %s\nwant %s", r.skipped, b, want)
	}
	for id, w := range map[string][2]string{idV4: {"root", `p"a$s\'` + "`пароль"}, idV5: {"admin", "v5-secret"}} {
		u, pw, err := s.Get(t.Context(), id)
		if err != nil || u != w[0] || pw != w[1] {
			t.Errorf("%s: %q %q %v", id, u, pw, err)
		}
	}
	if p.nPass != 1 || p.nCode != 1 || m.loginCount() != 1 {
		t.Errorf("окон: %d+%d, входов: %d", p.nPass, p.nCode, m.loginCount())
	}
}

func TestExpiredSessionAsksOnlyCode(t *testing.T) {
	p := good()
	m, s := setupSession(t, p)
	if _, _, err := s.Get(t.Context(), idV4); err != nil {
		t.Fatal(err)
	}
	m.expire()
	if _, _, err := s.Get(t.Context(), idV4); err != nil {
		t.Fatal(err)
	}
	if p.nPass != 1 || p.nCode != 2 {
		t.Errorf("фраз %d, кодов %d", p.nPass, p.nCode)
	}
}

func TestNoAccessDoesNotRelogin(t *testing.T) {
	p := good()
	m, s := setupSession(t, p)
	_, _, err := s.Get(t.Context(), "99999999-9999-4999-8999-999999999999")
	if err == nil || m.loginCount() != 1 || p.nCode != 1 {
		t.Errorf("err=%v входов=%d", err, m.loginCount())
	}
}

func TestRetriesWrongAnswers(t *testing.T) {
	p := &fakePrompt{pass: []string{"нет", testPass}, codes: []string{"abc", "000000", "123 456"}}
	_, s := setupSession(t, p)
	if _, _, err := s.Get(t.Context(), idV4); err != nil {
		t.Fatal(err)
	}
	if p.nPass != 2 || p.nCode != 3 || p.notes[1] == "" || p.notes[4] == "" {
		t.Errorf("%+v", p.notes)
	}
}

func TestGivesUpAfterWrongCodes(t *testing.T) {
	p := &fakePrompt{pass: []string{testPass}, codes: []string{"000000"}}
	_, s := setupSession(t, p)
	if _, _, err := s.Get(t.Context(), idV4); err == nil || p.nCode != maxAttempts {
		t.Errorf("err=%v кодов=%d", err, p.nCode)
	}
}

func TestParallelRequestsShareLoginAndCancel(t *testing.T) {
	for name, p := range map[string]*fakePrompt{
		"вход":   {pass: []string{testPass}, codes: []string{testCode}, delay: 200 * time.Millisecond},
		"отмена": {pass: []string{""}, codes: []string{testCode}, delay: 200 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			_, s := setupSession(t, p)
			var wg sync.WaitGroup
			for range 5 {
				wg.Go(func() {
					_, _, err := s.Get(context.Background(), idV4)
					if (name == "отмена") != (err == errCancelled) || (name == "вход" && err != nil) {
						t.Errorf("err=%v", err)
					}
				})
			}
			wg.Wait()
			if p.nPass != 1 {
				t.Errorf("окон: %d", p.nPass)
			}
		})
	}
}

func TestCancelledCodeIsPlainError(t *testing.T) {
	_, s := setupSession(t, &fakePrompt{pass: []string{testPass}, codes: []string{""}})
	if _, err := s.List(t.Context()); err != errCancelled {
		t.Errorf("%v", err)
	}
}

func TestChangedServerKeyStopsLogin(t *testing.T) {
	m, s := setupSession(t, good())
	other := must(crypto.PGP().KeyGeneration().AddUserId("x", "x@example.com").New().GenerateKey())
	s.cfg.ServerKey = must(other.GetArmoredPublicKey())
	_, err := s.List(t.Context())
	if err == nil || !strings.Contains(err.Error(), "изменился") || m.loginCount() != 0 {
		t.Errorf("err=%v входов=%d", err, m.loginCount())
	}
}

func TestUnsupportedSecondFactor(t *testing.T) {
	for _, prov := range []any{map[string]string{"duo": "x"}, []any{}} {
		t.Run(fmt.Sprint(prov), func(t *testing.T) {
			p := good()
			m, s := setupSession(t, p)
			m.providers = prov
			if _, err := s.List(t.Context()); err == nil || !strings.Contains(err.Error(), "TOTP") || p.nCode != 0 {
				t.Errorf("err=%v", err)
			}
		})
	}
}

func TestGetRejectsBadID(t *testing.T) {
	p := good()
	_, s := setupSession(t, p)
	for _, id := range []string{"", "../users/me", "$DynamicCredential.EffectiveID$", "{" + idV4 + "}"} {
		if _, _, err := s.Get(t.Context(), id); err == nil || p.nPass != 0 {
			t.Errorf("%q: %v", id, err)
		}
	}
}

func TestDocumentNames(t *testing.T) {
	t.Parallel()
	d := buildDocument([]Entry{
		{ID: idV4, Name: "srv", Username: "root"}, {ID: idV5, Name: "srv", Username: "admin"}, {ID: idTOTP, FolderID: "недоступна"},
	}, []api.Folder{{ID: folderA, Name: "пустая"}})
	var names []string
	for _, o := range d.Objects {
		names = append(names, o.Name)
	}
	if got := strings.Join(names, "|"); got != "srv (admin)|srv (root)|Без имени 33333333" {
		t.Error(got)
	}
	if b, _ := json.Marshal(buildDocument(nil, nil)); string(b) != `{"Objects":[]}` {
		t.Errorf("%s", b)
	}
}

func TestServerAddress(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"https://p.example.com/": "https://p.example.com", "https://e.com/passbolt/": "https://e.com/passbolt",
		"http://127.0.0.1:8080": "http://127.0.0.1:8080", "http://p.example.com": "", "p.example.com": "", "https://u:p@e.com": "", "file:///x": "",
	} {
		if got, err := normalizeServer(in); got != want || (err == nil) != (want != "") {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
}

func TestPrivateKeyChecks(t *testing.T) {
	t.Parallel()
	k := must(crypto.PGP().KeyGeneration().AddUserId("x", "x@example.com").New().GenerateKey())
	locked := must(must(crypto.PGP().LockKey(k, []byte("p"))).Armor())
	if fp, err := checkPrivateKey(locked); err != nil || fp != k.GetFingerprint() {
		t.Error(fp, err)
	}
	for _, bad := range []string{"мусор", must(k.Armor()), must(k.GetArmoredPublicKey())} {
		if _, err := checkPrivateKey(bad); err == nil {
			t.Error("принят негодный ключ")
		}
	}
}

// Сквозная проверка: настоящий фоновый процесс, сокет и блокировка.
func TestAgentProcess(t *testing.T) {
	m := newMock(t)
	dir := must(os.MkdirTemp("/tmp", "p4r")) // путь к сокету ограничен 104 байтами
	t.Setenv("PASSBOLT4ROYAL_HOME", dir)
	t.Cleanup(func() { _, _ = call(dir, request{Op: "lock"}); os.RemoveAll(dir) })
	if _, err := callStarting(dir, request{Op: "list"}); err == nil || !strings.Contains(err.Error(), "не настроен") {
		t.Fatalf("без настройки: %v", err)
	}
	if err := saveConfig(dir, m.config()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key"), []byte(m.userArmor), 0o600); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			b, err := callStarting(dir, request{Op: "get", ID: idV5})
			if err != nil || string(b) != `{"Password":"v5-secret","Username":"admin"}` {
				t.Errorf("%s %v", b, err)
			}
		})
	}
	wg.Wait()
	if n := m.loginCount(); n != 1 {
		t.Errorf("входов: %d", n)
	}
	logged := string(must(os.ReadFile(filepath.Join(dir, "agent.log"))))
	if !strings.Contains(logged, idV5+": логин есть, пароль есть") || strings.Contains(logged, "v5-secret") || strings.Contains(logged, "admin") {
		t.Errorf("журнал: %s", logged)
	}
	if _, err := call(dir, request{Op: "lock"}); err != nil {
		t.Fatal(err)
	}
	for range 40 {
		if _, err := call(dir, request{Op: "get", ID: idV5}); errors.Is(err, errAgentDown) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Error("агент не завершился после lock")
}

func TestDescribeHidesValues(t *testing.T) {
	t.Parallel()
	for in, want := range map[[2]string]string{
		{"", "x"}:       "логин пустой, пароль есть",
		{"root", "x\n"}: "логин есть, пароль есть, но с пробелом или переводом строки на краю",
		{"root", ""}:    "логин есть, пароль пустой",
	} {
		if got := describe(in[0], in[1]); got != want {
			t.Error(got)
		}
	}
}

func TestAgentStopsAfterUpdate(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "bin")
	write := func(name string) { must(0, os.WriteFile(name, []byte("x"), 0o600)) }
	write(p)
	was := must(os.Stat(p))
	if replaced(p, was) {
		t.Fatal("файл не менялся")
	}
	write(p + ".new")
	must(0, os.Rename(p+".new", p))
	if !replaced(p, was) {
		t.Error("замена не замечена")
	}
	ctx, cancel := context.WithCancel(t.Context())
	a := &agent{stop: cancel, lastUsed: time.Now()}
	go a.autoLock(ctx, time.Hour, func() bool { return replaced(p, was) })
	select {
	case <-ctx.Done():
	case <-time.After(10 * time.Second):
		t.Error("агент не завершился")
	}
}
