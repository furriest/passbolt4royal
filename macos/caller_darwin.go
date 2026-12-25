package main

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation -lproc -lbsm
#include <Security/Security.h>
#include <bsm/libbsm.h>
#include <libproc.h>
#include <sys/socket.h>
#include <sys/un.h>

static int p4r_check(CFDictionaryRef attrs, const char *reqText) {
	SecCodeRef code = NULL;
	SecRequirementRef req = NULL;
	CFStringRef text = CFStringCreateWithCString(NULL, reqText, kCFStringEncodingUTF8);
	OSStatus st = SecCodeCopyGuestWithAttributes(NULL, attrs, kSecCSDefaultFlags, &code);
	if (st == errSecSuccess) st = SecRequirementCreateWithString(text, kSecCSDefaultFlags, &req);
	if (st == errSecSuccess) st = SecCodeCheckValidity(code, kSecCSDefaultFlags, req);
	if (code) CFRelease(code);
	if (req) CFRelease(req);
	CFRelease(text);
	return st;
}

// Процесс на другом конце сокета определяется по audit token: в отличие от PID,
// его нельзя подменить повторным использованием номера.
static int p4r_check_peer(int fd, const char *req, int *pid) {
	audit_token_t tok;
	socklen_t len = sizeof tok;
	if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &tok, &len) != 0) return -1;
	*pid = audit_token_to_pid(tok);
	CFDataRef data = CFDataCreate(NULL, (const UInt8 *)&tok, sizeof tok);
	const void *k[] = {kSecGuestAttributeAudit}, *v[] = {data};
	CFDictionaryRef d = CFDictionaryCreate(NULL, k, v, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	int st = p4r_check(d, req);
	CFRelease(d);
	CFRelease(data);
	return st;
}

static int p4r_check_pid(int pid, const char *req) {
	CFNumberRef n = CFNumberCreate(NULL, kCFNumberIntType, &pid);
	const void *k[] = {kSecGuestAttributePid}, *v[] = {n};
	CFDictionaryRef d = CFDictionaryCreate(NULL, k, v, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	int st = p4r_check(d, req);
	CFRelease(d);
	CFRelease(n);
	return st;
}

static int p4r_ppid(int pid) {
	struct proc_bsdinfo i;
	if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &i, sizeof i) != sizeof i) return -1;
	return i.pbi_ppid;
}

static int p4r_self_requirement(char *buf, int size) {
	SecCodeRef self = NULL;
	SecStaticCodeRef st = NULL;
	SecRequirementRef req = NULL;
	CFStringRef text = NULL;
	OSStatus e = SecCodeCopySelf(kSecCSDefaultFlags, &self);
	if (e == errSecSuccess) e = SecCodeCopyStaticCode(self, kSecCSDefaultFlags, &st);
	if (e == errSecSuccess) e = SecCodeCopyDesignatedRequirement(st, kSecCSDefaultFlags, &req);
	if (e == errSecSuccess) e = SecRequirementCopyString(req, kSecCSDefaultFlags, &text);
	if (e == errSecSuccess && !CFStringGetCString(text, buf, size, kCFStringEncodingUTF8)) e = -1;
	if (text) CFRelease(text);
	if (req) CFRelease(req);
	if (st) CFRelease(st);
	if (self) CFRelease(self);
	return e;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"net"
	"unsafe"
)

const (
	royalRequirement = `identifier "com.lemonmojo.RoyalTSX.App" and anchor apple generic and certificate leaf[subject.OU] = VXP8K9EDP6`
	// Royal запускает скрипт через системную оболочку.
	shellRequirement = `anchor apple and (identifier "com.apple.bash" or identifier "com.apple.sh" or identifier "com.apple.env")`
)

var errCaller = errors.New("доступ запрещён: пароли выдаются только Royal TSX")

// callerPolicy решает, кому агент отвечает.
type callerPolicy struct{ self, royal string }

func newCallerPolicy() (*callerPolicy, error) {
	var buf [4096]C.char
	if st := C.p4r_self_requirement(&buf[0], C.int(len(buf))); st != 0 {
		return nil, fmt.Errorf("не удалось прочитать собственную подпись (%d)", int(st))
	}
	return &callerPolicy{self: C.GoString(&buf[0]), royal: royalRequirement}, nil
}

// allow пропускает list и get, только если к сокету обратилась эта же программа,
// а запустил её Royal TSX напрямую или через системную оболочку.
func (p *callerPolicy) allow(conn net.Conn, op string) error {
	if op == "lock" {
		return nil // только сбрасывает вход; нужен и новой версии программы
	}
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return errCaller
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	self := C.CString(p.self)
	defer C.free(unsafe.Pointer(self))
	var pid, st C.int
	if err := raw.Control(func(fd uintptr) { st = C.p4r_check_peer(C.int(fd), self, &pid) }); err != nil {
		return err
	}
	if st != 0 {
		return fmt.Errorf("%w (обратилась другая программа, код %d)", errCaller, int(st))
	}
	if op == "unlock" {
		return nil // вход из окна настройки, паролей в ответе нет
	}
	for range 3 {
		if pid = C.p4r_ppid(pid); pid <= 1 {
			break
		}
		if matches(pid, p.royal) {
			return nil
		}
		if !matches(pid, shellRequirement) {
			break
		}
	}
	return fmt.Errorf("%w (запустил процесс %s)", errCaller, processPath(pid))
}

func matches(pid C.int, requirement string) bool {
	r := C.CString(requirement)
	defer C.free(unsafe.Pointer(r))
	return C.p4r_check_pid(pid, r) == 0
}

func processPath(pid C.int) string {
	var buf [4096]C.char
	if pid <= 0 || C.proc_pidpath(pid, unsafe.Pointer(&buf[0]), C.uint32_t(len(buf))) <= 0 {
		return "неизвестен"
	}
	return C.GoString(&buf[0])
}
