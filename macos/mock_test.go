package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/ProtonMail/gopenpgp/v3/crypto"
	"github.com/google/uuid"
)

const (
	testPass   = "верная фраза"
	testCode   = "123456"
	typeString = "669f8c64-242a-59fb-92fc-81f660975fd3"
	typeV5     = "a1b2c3d4-0000-4000-8000-000000000005"
	typeTOTP   = "a1b2c3d4-0000-4000-8000-000000000006"
	idV4       = "11111111-1111-4111-8111-111111111111"
	idV5       = "22222222-2222-4222-8222-222222222222"
	idTOTP     = "33333333-3333-4333-8333-333333333333"
	folderA    = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	folderB    = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
)

// mockPassbolt имитирует API в объёме, который использует go-passbolt.
type mockPassbolt struct {
	t                    *testing.T
	srv                  *httptest.Server
	serverKey, userKey   *crypto.Key
	serverPub, userArmor string

	mu        sync.Mutex
	loginTok  string
	session   string
	mfa       string
	logins    int
	providers any
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func newMock(t *testing.T) *mockPassbolt {
	pgp := crypto.PGP()
	m := &mockPassbolt{t: t, providers: map[string]string{"totp": "/mfa/verify/totp.json"}}
	m.serverKey = must(pgp.KeyGeneration().AddUserId("server", "s@example.com").New().GenerateKey())
	m.userKey = must(pgp.KeyGeneration().AddUserId("user", "u@example.com").New().GenerateKey())
	m.serverPub = must(m.serverKey.GetArmoredPublicKey())
	m.userArmor = must(must(pgp.LockKey(m.userKey, []byte(testPass))).Armor())
	m.srv = httptest.NewServer(m)
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockPassbolt) config() *Config {
	return &Config{Server: m.srv.URL, KeyFingerprint: m.userKey.GetFingerprint(), ServerKey: m.serverPub, AutoLockMinutes: 5}
}

func (m *mockPassbolt) encrypt(s string) string {
	pub := must(m.userKey.ToPublic())
	h := must(crypto.PGP().Encryption().Recipient(pub).New())
	return must(must(h.Encrypt([]byte(s))).Armor())
}

func (m *mockPassbolt) expire()         { m.mu.Lock(); m.session = ""; m.mfa = ""; m.mu.Unlock() }
func (m *mockPassbolt) loginCount() int { m.mu.Lock(); defer m.mu.Unlock(); return m.logins }

func (m *mockPassbolt) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	path := "/" + strings.TrimLeft(r.URL.Path, "/")
	reply := func(code int, msg, u string, body any) {
		st := "success"
		if code >= 400 {
			st = "error"
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{"header": map[string]any{"status": st, "code": code, "message": msg, "url": u}, "body": body})
	}
	ok := func(body any) { reply(200, "ok", path, body) }
	var in struct {
		Auth struct {
			KeyID  string `json:"keyid"`
			Token  string `json:"user_token_result"`
			Verify string `json:"server_verify_token"`
		} `json:"gpg_auth"`
		TOTP string `json:"totp"`
	}
	if r.Method == "POST" {
		_ = json.NewDecoder(r.Body).Decode(&in)
	}

	switch path {
	case "/auth/verify.json":
		if r.Method == "GET" {
			ok(map[string]string{"fingerprint": m.serverKey.GetFingerprint(), "keydata": m.serverPub})
			return
		}
		d := must(crypto.PGP().Decryption().DecryptionKey(m.serverKey).New())
		if res, err := d.Decrypt([]byte(in.Auth.Verify), crypto.Armor); err == nil {
			w.Header().Set("X-GPGAuth-Verify-Response", string(res.Bytes()))
		}
		reply(400, "The authentication failed.", path, nil)
		return
	case "/auth/login.json":
		if !strings.EqualFold(in.Auth.KeyID, m.userKey.GetFingerprint()) {
			reply(400, "unknown key", path, nil)
			return
		}
		if in.Auth.Token == "" {
			m.loginTok = "gpgauthv1.3.0|36|" + uuid.NewString() + "|gpgauthv1.3.0"
			w.Header().Set("X-GPGAuth-User-Auth-Token", url.QueryEscape(m.encrypt(m.loginTok)))
			reply(400, "The authentication failed.", path, nil)
			return
		}
		if in.Auth.Token != m.loginTok {
			reply(400, "bad token", path, nil)
			return
		}
		m.logins++
		m.session, m.mfa = uuid.NewString(), ""
		http.SetCookie(w, &http.Cookie{Name: "passbolt_session", Value: m.session})
		ok(nil)
		return
	}

	if c, err := r.Cookie("passbolt_session"); err != nil || m.session == "" || c.Value != m.session {
		reply(401, "Authentication is required to continue", path, nil)
		return
	}
	if path == "/mfa/verify/totp.json" {
		if in.TOTP != testCode {
			reply(400, "The OTP is not valid.", path, nil)
			return
		}
		m.mfa = uuid.NewString()
		http.SetCookie(w, &http.Cookie{Name: "passbolt_mfa", Value: m.mfa})
		ok(nil)
		return
	}
	if c, err := r.Cookie("passbolt_mfa"); err != nil || m.mfa == "" || c.Value != m.mfa {
		reply(403, "MFA authentication is required.", "/mfa/verify/error.json", map[string]any{"providers": m.providers})
		return
	}

	v4 := map[string]any{"id": idV4, "name": "db", "username": "root", "uri": "ssh://db", "resource_type_id": typeString, "folder_parent_id": folderB}
	switch path {
	case "/users/me.json":
		ok(map[string]string{"id": uuid.NewString()})
	case "/settings.json":
		ok(map[string]any{"passbolt": map[string]any{"plugins": map[string]any{}}})
	case "/auth/is-authenticated.json":
		ok(nil)
	case "/resource-types.json":
		ok([]any{map[string]string{"id": typeString, "slug": "password-string"}, map[string]string{"id": typeV5, "slug": "v5-default"}, map[string]string{"id": typeTOTP, "slug": "totp"}})
	case "/resource-types/" + typeString + ".json":
		ok(map[string]string{"id": typeString, "slug": "password-string"})
	case "/resource-types/" + typeV5 + ".json":
		ok(map[string]string{"id": typeV5, "slug": "v5-default"})
	case "/resources.json":
		ok([]any{v4, m.v5(), map[string]string{"id": idTOTP, "name": "otp", "resource_type_id": typeTOTP}})
	case "/resources/" + idV4 + ".json":
		ok(v4)
	case "/resources/" + idV5 + ".json":
		ok(m.v5())
	case "/secrets/resource/" + idV4 + ".json":
		ok(map[string]string{"data": m.encrypt(`p"a$s\'` + "`пароль")})
	case "/secrets/resource/" + idV5 + ".json":
		ok(map[string]string{"data": m.encrypt(`{"object_type":"PASSBOLT_SECRET_DATA","resource_type_id":"` + typeV5 + `","password":"v5-secret","description":""}`)})
	case "/folders.json":
		ok([]any{map[string]string{"id": folderA, "name": "Prod"}, map[string]string{"id": folderB, "name": "DB", "folder_parent_id": folderA}})
	default:
		if strings.HasPrefix(path, "/resources/") {
			reply(403, "no access", path, nil)
			return
		}
		m.t.Errorf("неожиданный запрос %s %s", r.Method, path)
		reply(404, "not found", path, nil)
	}
}

func (m *mockPassbolt) v5() map[string]any {
	return map[string]any{"id": idV5, "resource_type_id": typeV5, "metadata_key_type": "user_key",
		"metadata": m.encrypt(`{"object_type":"PASSBOLT_RESOURCE_METADATA","resource_type_id":"` + typeV5 + `","name":"web","username":"admin","uris":["https://web"]}`)}
}
