package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Тесты пишут временные записи в настоящую Связку ключей, поэтому включаются явно.
func needKeychain(t *testing.T) {
	if os.Getenv("TEST_KEYCHAIN") == "" {
		t.Skip("задайте TEST_KEYCHAIN=1")
	}
}

func TestKeychainRoundTrip(t *testing.T) {
	needKeychain(t)
	ref, want := newKeyRef("test"), strings.Repeat("ключ", 3000)
	if err := saveKey(ref, want); err != nil {
		t.Fatal(err)
	}
	defer deleteKey(ref)
	if got, err := loadKey(ref); err != nil || got != want {
		t.Fatalf("len=%d %v", len(got), err)
	}
}

// Повторная настройка после обновления: прежний ключ записала сборка с другой подписью.
func TestKeychainAfterUpdate(t *testing.T) {
	needKeychain(t)
	other := filepath.Join(t.TempDir(), "other")
	if out, err := exec.Command("go", "build", "-ldflags=-s -w", "-o", other, "./testdata/keyowner").CombinedOutput(); err != nil {
		t.Fatalf("%s", out)
	}
	oldRef := newKeyRef("test")
	if out, err := exec.Command(other, "add", oldRef).CombinedOutput(); err != nil {
		t.Fatalf("%s", out)
	}
	defer func() {
		if out, err := exec.Command(other, "delete", oldRef).CombinedOutput(); err != nil {
			t.Errorf("временная запись осталась: %s", out)
		}
	}()
	t.Logf("удаление чужой записи: %v", deleteKey(oldRef))
	ref := newKeyRef("test")
	if err := saveKey(ref, "новый"); err != nil {
		t.Fatal(err)
	}
	defer deleteKey(ref)
	if got, err := loadKey(ref); err != nil || got != "новый" {
		t.Fatal(got, err)
	}
}
