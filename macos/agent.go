package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

type request struct {
	Op string `json:"op"`
	ID string `json:"id,omitempty"`
}

type response struct {
	Error string          `json:"error,omitempty"`
	Data  json.RawMessage `json:"data,omitempty"`
}

type agent struct {
	session *Session
	stop    context.CancelFunc
	allow   func(conn net.Conn, op string) error

	mu       sync.Mutex
	active   int
	lastUsed time.Time
}

func socketPath(dir string) string { return filepath.Join(dir, "agent.sock") }

// runAgent — фоновый процесс. Только он держит в памяти ключ и сессию;
// блокировка — это его завершение.
func runAgent(dir string, prompt Prompter, loadKey func(string) (string, error), allow func(net.Conn, string) error) error {
	lock, err := os.OpenFile(filepath.Join(dir, "agent.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil // другой агент уже работает
	}
	cfg, err := loadConfig(dir)
	if err != nil {
		return err
	}
	// Блокировка наша, значит оставшийся сокет никому не принадлежит.
	_ = os.Remove(socketPath(dir))
	l, err := net.Listen("unix", socketPath(dir))
	if err != nil {
		return err
	}
	defer l.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &agent{
		session:  &Session{cfg: cfg, loadKey: loadKey, prompt: prompt},
		stop:     cancel,
		allow:    allow,
		lastUsed: time.Now(),
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	binary, err := os.Stat(self)
	if err != nil {
		return err
	}
	go a.autoLock(ctx, time.Duration(cfg.AutoLockMinutes)*time.Minute, func() bool { return replaced(self, binary) })
	go func() { <-ctx.Done(); l.Close() }()
	for {
		conn, err := l.Accept()
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return err
		}
		go a.serve(ctx, conn)
	}
}

func (a *agent) autoLock(ctx context.Context, idle time.Duration, updated func() bool) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.mu.Lock()
			// Round(0) убирает монотонные часы: они стоят, пока Mac спит.
			expired := a.active == 0 && time.Now().Round(0).Sub(a.lastUsed.Round(0)) > idle
			a.mu.Unlock()
			// Обновлённую программу старый агент не признает своей, поэтому уступает место.
			if expired || updated() {
				a.stop()
				return
			}
		}
	}
}

// replaced сообщает, что файл программы удалили или заменили.
func replaced(path string, was os.FileInfo) bool {
	now, err := os.Stat(path)
	return err != nil || !os.SameFile(was, now)
}

func (a *agent) serve(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	var req request
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err := json.NewDecoder(conn).Decode(&req); err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	// Если Royal прервал скрипт, соединение закроется и окно входа пропадёт.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { _, _ = io.Copy(io.Discard, conn); cancel() }()

	// Проверка идёт до окна входа, чтобы чужая программа не могла его вызвать.
	var data any
	err := a.allow(conn, req.Op)
	if err == nil {
		data, err = a.handle(ctx, req)
	}
	var res response
	if err == nil {
		res.Data, err = json.Marshal(data)
	}
	if err != nil {
		res = response{Error: err.Error()}
		log.Printf("%s: %v", req.Op, err)
	}
	_ = json.NewEncoder(conn).Encode(res)
	if req.Op == "lock" {
		a.stop()
	}
}

func (a *agent) handle(ctx context.Context, req request) (any, error) {
	switch req.Op {
	case "lock":
		return true, nil
	case "list", "get", "unlock":
	default:
		return nil, fmt.Errorf("неизвестная операция %q", req.Op)
	}

	a.mu.Lock()
	a.active++
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.active--
		a.lastUsed = time.Now()
		a.mu.Unlock()
	}()

	if req.Op != "get" {
		r, err := a.session.List(ctx)
		if err != nil {
			return nil, err
		}
		if r.skipped > 0 {
			log.Printf("list: не удалось прочитать записей: %d", r.skipped)
		}
		if r.skipped > 0 && len(r.entries) == 0 {
			return nil, fmt.Errorf("ни одну запись не удалось прочитать (всего %d)", r.skipped)
		}
		if req.Op == "unlock" {
			return len(r.entries), nil
		}
		log.Printf("list: отдано записей: %d", len(r.entries))
		return buildDocument(r.entries, r.folders), nil
	}
	log.Printf("get %.36q: запрос", req.ID)
	user, pass, err := a.session.Get(ctx, req.ID)
	if err != nil {
		return nil, err
	}
	log.Printf("get %s: %s", req.ID, describe(user, pass))
	if pass == "" {
		return nil, errors.New("в записи Passbolt пустой пароль")
	}
	return map[string]string{"Username": user, "Password": pass}, nil
}

// describe описывает ответ для журнала, не раскрывая логин и пароль.
func describe(user, pass string) string {
	one := func(name, v string) string {
		switch {
		case v == "":
			return name + " пустой"
		case strings.TrimSpace(v) != v:
			return name + " есть, но с пробелом или переводом строки на краю"
		}
		return name + " есть"
	}
	return one("логин", user) + ", " + one("пароль", pass)
}

var errAgentDown = errors.New("агент не запущен")

// call отправляет один запрос агенту и ждёт ответа, в том числе пока открыто окно входа.
func call(dir string, req request) (json.RawMessage, error) {
	conn, err := net.Dial("unix", socketPath(dir))
	if err != nil {
		return nil, errAgentDown
	}
	defer conn.Close()
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return nil, err
	}
	var res response
	if err := json.NewDecoder(conn).Decode(&res); err != nil {
		return nil, errors.New("агент завершился, не ответив; подробности в agent.log")
	}
	if res.Error != "" {
		return nil, errors.New(res.Error)
	}
	return res.Data, nil
}

// callStarting запускает агента, если он ещё не работает.
func callStarting(dir string, req request) (json.RawMessage, error) {
	data, err := call(dir, req)
	if !errors.Is(err, errAgentDown) {
		return data, err
	}
	if _, err := loadConfig(dir); err != nil {
		return nil, err
	}
	if err := spawnAgent(dir); err != nil {
		return nil, fmt.Errorf("не удалось запустить агента: %w", err)
	}
	for range 100 {
		time.Sleep(50 * time.Millisecond)
		if data, err = call(dir, req); !errors.Is(err, errAgentDown) {
			return data, err
		}
	}
	return nil, errors.New("агент не запустился; подробности в agent.log")
}

func spawnAgent(dir string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	logFile, err := os.OpenFile(filepath.Join(dir, "agent.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer logFile.Close()
	cmd := exec.Command(self, "agent")
	cmd.Stderr = logFile // stdout не наследуется, иначе Royal ждал бы его закрытия
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
