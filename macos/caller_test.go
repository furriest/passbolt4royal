package main

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Роль Royal TSX играет сам тестовый процесс: проверяется его настоящая подпись.
func TestCallerPolicy(t *testing.T) {
	t.Parallel()
	real := must(newCallerPolicy())
	asRoyal := &callerPolicy{self: real.self, royal: real.self}
	self := must(os.Executable())
	for name, tc := range map[string]struct {
		policy *callerPolicy
		op     string
		args   []string // SOCK заменяется путём к сокету
		ok     bool
	}{
		"напрямую из Royal":              {asRoyal, "get", []string{self, "peer", "SOCK"}, true},
		"через bash":                     {asRoyal, "get", []string{"/bin/bash", "-c", `"$0" peer "$1"; true`, self, "SOCK"}, true},
		"через постороннюю программу":    {asRoyal, "get", []string{"/usr/bin/perl", "-e", "system(@ARGV)", self, "peer", "SOCK"}, false},
		"чужой клиент сокета":            {asRoyal, "get", []string{"/usr/bin/nc", "-U", "SOCK"}, false},
		"чужой клиент просит вход":       {asRoyal, "unlock", []string{"/usr/bin/nc", "-U", "SOCK"}, false},
		"запуск не из Royal":             {real, "get", []string{self, "peer", "SOCK"}, false},
		"список не из Royal":             {real, "list", []string{self, "peer", "SOCK"}, false},
		"вход из окна настройки":         {real, "unlock", []string{self, "peer", "SOCK"}, true},
		"блокировать может любой клиент": {real, "lock", []string{"/usr/bin/nc", "-U", "SOCK"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := must(os.MkdirTemp("/tmp", "p4r"))
			defer os.RemoveAll(dir)
			sock := filepath.Join(dir, "s")
			l := must(net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"}))
			defer l.Close()
			args := append([]string{}, tc.args...)
			for i := range args {
				if args[i] == "SOCK" {
					args[i] = sock
				}
			}
			cmd := exec.Command(args[0], args[1:]...)
			in := must(cmd.StdinPipe()) // nc выходит, если stdin закрыт
			defer in.Close()
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			_ = l.SetDeadline(time.Now().Add(10 * time.Second))
			conn, err := l.Accept()
			if err != nil {
				t.Fatal(err)
			}
			err = tc.policy.allow(conn, tc.op)
			conn.Close()
			in.Close()
			_ = cmd.Wait()
			if (err == nil) != tc.ok || (err != nil && !errors.Is(err, errCaller)) {
				t.Errorf("%v", err)
			}
		})
	}
}
