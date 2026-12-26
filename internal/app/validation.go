package app

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"

	"golang.org/x/crypto/argon2"
)

// NamespacePolicy mirrors Infra's inventory/namespace.yml rendered as JSON.
type NamespacePolicy struct {
	Rules struct {
		Regex                       string `json:"regex"`
		MinLength                   int    `json:"min_length"`
		MaxLength                   int    `json:"max_length"`
		AllDigitsForbidden          bool   `json:"all_digits_forbidden"`
		ConsecutiveHyphensForbidden bool   `json:"consecutive_hyphens_forbidden"`
	} `json:"rules"`
	Patterns []string `json:"patterns"`
	Reserved []string `json:"reserved"`

	compiledRegex *regexp.Regexp
	reservedSet   map[string]struct{}
}

func LoadNamespacePolicy(path string) (*NamespacePolicy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read namespace policy: %w", err)
	}
	var p NamespacePolicy
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("parse namespace policy: %w", err)
	}
	if p.Rules.MinLength == 0 {
		p.Rules.MinLength = 3
	}
	if p.Rules.MaxLength == 0 {
		p.Rules.MaxLength = 32
	}
	if p.Rules.Regex != "" {
		re, err := regexp.Compile(p.Rules.Regex)
		if err != nil {
			return nil, fmt.Errorf("compile namespace regex: %w", err)
		}
		p.compiledRegex = re
	}
	p.reservedSet = make(map[string]struct{}, len(p.Reserved))
	for _, r := range p.Reserved {
		p.reservedSet[strings.ToLower(strings.TrimSpace(r))] = struct{}{}
	}
	return &p, nil
}

// ValidateUsername returns a localized error key if the username is invalid.
func (p *NamespacePolicy) ValidateUsername(raw string) (string, string) {
	u := strings.ToLower(strings.TrimSpace(raw))
	if u == "" {
		return "", "username_required"
	}
	if len(u) < p.Rules.MinLength || len(u) > p.Rules.MaxLength {
		return "", "username_length"
	}
	for i := 0; i < len(u); i++ {
		c := u[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return "", "username_alphabet"
		}
	}
	if u[0] == '-' || u[len(u)-1] == '-' {
		return "", "username_hyphen_edge"
	}
	if p.Rules.ConsecutiveHyphensForbidden && strings.Contains(u, "--") {
		return "", "username_hyphen_repeat"
	}
	if p.Rules.AllDigitsForbidden {
		allDigits := true
		for i := 0; i < len(u); i++ {
			if u[i] < '0' || u[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return "", "username_digits"
		}
	}
	if p.compiledRegex != nil && !p.compiledRegex.MatchString(u) {
		return "", "username_alphabet"
	}
	if _, banned := p.reservedSet[u]; banned {
		return "", "username_reserved"
	}
	for _, pat := range p.Patterns {
		pat = strings.ToLower(strings.TrimSpace(pat))
		if strings.HasSuffix(pat, "*") && strings.HasPrefix(u, strings.TrimSuffix(pat, "*")) {
			return "", "username_prefix"
		}
		if u == pat {
			return "", "username_reserved"
		}
	}
	return u, ""
}

// ValidateExternalEmail checks shape and forbids claiming the park's mail domain.
func ValidateExternalEmail(raw, mailDomain string) (string, string) {
	e := strings.ToLower(strings.TrimSpace(raw))
	if e == "" || !strings.Contains(e, "@") {
		return "", "email_required"
	}
	idx := strings.LastIndex(e, "@")
	local, domain := e[:idx], e[idx+1:]
	if local == "" || domain == "" || !strings.Contains(domain, ".") ||
		strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") ||
		strings.ContainsAny(e, " \t\r\n") {
		return "", "email_incomplete"
	}
	md := strings.ToLower(strings.TrimSpace(mailDomain))
	if md != "" && (domain == md || strings.HasSuffix(domain, "."+md)) {
		return "", "email_internal"
	}
	return e, ""
}

// AllowedInviteTiers maps invite tier keys strictly to LLDAP group names so
// an invite row can never grant an arbitrary or admin group.
var AllowedInviteTiers = map[string]string{
	"community": "Community",
	"members":   "Members",
}

// AllowedAppPasswordServices allow-lists non-SSO services that may hold
// auto-generated App Passwords (ADR-0022).
var AllowedAppPasswordServices = map[string]bool{
	"mail":   true,
	"mumble": true,
}

// Argon2idParams matches the park's measured 2-vCPU hardware profile.
const (
	Argon2MemoryKiB  uint32 = 47104 // 46 MiB
	Argon2TimeCost   uint32 = 2
	Argon2Parallel   uint8  = 1
	Argon2SaltLen           = 16
	Argon2KeyLen            = 32
)

// HashArgon2idPHC returns a standard PHC string accepted by both Django/Authelia
// and Dovecot 2.4 (`{ARGON2ID}` prefix added only in the Dovecot passwd-file).
func HashArgon2idPHC(password string) (string, error) {
	salt := make([]byte, Argon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	sum := argon2.IDKey([]byte(password), salt, Argon2TimeCost, Argon2MemoryKiB, Argon2Parallel, Argon2KeyLen)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Sum := base64.RawStdEncoding.EncodeToString(sum)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, Argon2MemoryKiB, Argon2TimeCost, Argon2Parallel, b64Salt, b64Sum), nil
}

// VerifyArgon2idPHC verifies a plaintext password against a PHC Argon2id hash.
func VerifyArgon2idPHC(encoded, password string) (bool, error) {
	encoded = strings.TrimPrefix(encoded, "{ARGON2ID}")
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("unsupported hash format")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, errors.New("unsupported argon2 version")
	}
	var mem, timeCost uint32
	var parallel uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &timeCost, &parallel); err != nil {
		return false, errors.New("invalid argon2 params")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, err
	}
	got := argon2.IDKey([]byte(password), salt, timeCost, mem, parallel, uint32(len(expected)))
	return subtle.ConstantTimeCompare(got, expected) == 1, nil
}

// GenerateAppPassword emits a CSPRNG 24-character password formatted in
// four-character groups (~120 bits of entropy, unambiguous alphabet).
func GenerateAppPassword() (string, error) {
	const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	const total = 24
	raw := make([]byte, total)
	out := make([]byte, 0, total+5)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	for i := 0; i < total; i++ {
		if i > 0 && i%4 == 0 {
			out = append(out, '-')
		}
		out = append(out, alphabet[int(raw[i])%len(alphabet)])
	}
	return string(out), nil
}

// GenerateToken returns a URL-safe random token (32 bytes -> 43 chars).
func GenerateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// NormalizeAppPassword strips visual dashes/spaces before hashing or verifying.
func NormalizeAppPassword(pw string) string {
	pw = strings.ReplaceAll(pw, "-", "")
	pw = strings.ReplaceAll(pw, " ", "")
	return pw
}
