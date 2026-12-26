package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testPolicy(t *testing.T) *NamespacePolicy {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "reserved-names.json")
	raw := `{
		"rules": {
			"regex": "^[a-z0-9](?:[a-z0-9-]{1,30})[a-z0-9]$",
			"min_length": 3,
			"max_length": 32,
			"all_digits_forbidden": true,
			"consecutive_hyphens_forbidden": true
		},
		"patterns": ["svc-*", "test-*"],
		"reserved": ["admin", "postmaster", "danya"]
	}`
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	pol, err := LoadNamespacePolicy(p)
	if err != nil {
		t.Fatal(err)
	}
	return pol
}

func TestValidateUsername(t *testing.T) {
	pol := testPolicy(t)
	cases := []struct {
		in   string
		want string
		err  string
	}{
		{"Alice", "alice", ""},
		{"user-1", "user-1", ""},
		{"ab", "", "username_length"},
		{"12345", "", "username_digits"},
		{"a--b", "", "username_hyphen_repeat"},
		{"-abc", "", "username_hyphen_edge"},
		{"abc-", "", "username_hyphen_edge"},
		{"admin", "", "username_reserved"},
		{"svc-foo", "", "username_prefix"},
		{"test-bar", "", "username_prefix"},
		{"bad_name", "", "username_alphabet"},
	}
	for _, tc := range cases {
		got, errKey := pol.ValidateUsername(tc.in)
		if got != tc.want || errKey != tc.err {
			t.Errorf("ValidateUsername(%q) = (%q,%q), want (%q,%q)", tc.in, got, errKey, tc.want, tc.err)
		}
	}
}

func TestValidateExternalEmail(t *testing.T) {
	if _, err := ValidateExternalEmail("me@nada.mu", "nada.mu"); err != "email_internal" {
		t.Fatalf("expected internal rejection, got %q", err)
	}
	if _, err := ValidateExternalEmail("me@sub.nada.mu", "nada.mu"); err != "email_internal" {
		t.Fatalf("expected subdomain rejection, got %q", err)
	}
	if _, err := ValidateExternalEmail("broken", "nada.mu"); err != "email_required" {
		t.Fatalf("expected missing @ rejection, got %q", err)
	}
	got, err := ValidateExternalEmail("  User@Example.COM ", "nada.mu")
	if err != "" || got != "user@example.com" {
		t.Fatalf("got (%q,%q)", got, err)
	}
}

func TestArgon2idAndAppPassword(t *testing.T) {
	pw, err := GenerateAppPassword()
	if err != nil {
		t.Fatal(err)
	}
	if len(NormalizeAppPassword(pw)) != 24 {
		t.Fatalf("unexpected normalized length: %q", pw)
	}
	hash, err := HashArgon2idPHC(NormalizeAppPassword(pw))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=47104,t=2,p=1$") {
		t.Fatalf("unexpected PHC header: %s", hash)
	}
	ok, err := VerifyArgon2idPHC("{ARGON2ID}"+hash, NormalizeAppPassword(pw))
	if err != nil || !ok {
		t.Fatalf("verify failed: ok=%v err=%v", ok, err)
	}
	bad, err := VerifyArgon2idPHC("{ARGON2ID}"+hash, "wrong-password")
	if err != nil || bad {
		t.Fatalf("expected mismatch: bad=%v err=%v", bad, err)
	}
}

func TestSealerRoundTrip(t *testing.T) {
	key := strings.Repeat("ab", 32)
	s, err := NewSealerFromHexKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := s.Seal("super-secret-pass")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sealed, "super-secret-pass") {
		t.Fatal("sealed output leaked plaintext")
	}
	got, err := s.Open(sealed)
	if err != nil || got != "super-secret-pass" {
		t.Fatalf("open failed: %q err=%v", got, err)
	}
}

func TestWriteDovecotAppPasswordsFileMultiDevice(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "dovecot", "app-passwords")
	rows := []AppPasswordRow{
		{Username: "Alice", Service: "mail", Hash: "$argon2id$v=19$m=47104,t=2,p=1$aaa$bbb"},
		{Username: "alice", Service: "mail", Hash: "{ARGON2ID}$argon2id$v=19$m=47104,t=2,p=1$ccc$ddd"},
	}
	if err := WriteDovecotAppPasswordsFile(dest, rows); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected header + 2 device rows, got %d: %q", len(lines), string(raw))
	}
	if !strings.HasPrefix(lines[1], "alice\t{ARGON2ID}$argon2id$") {
		t.Fatalf("bad line 1: %q", lines[1])
	}
	if !strings.HasPrefix(lines[2], "alice\t{ARGON2ID}$argon2id$") {
		t.Fatalf("bad line 2: %q", lines[2])
	}
	info, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("expected 0640, got %o", info.Mode().Perm())
	}
}
