package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type memInvite struct {
	code      string
	tier      string
	expiresAt time.Time
	usedAt    *time.Time
	usedBy    string
}

type memPending struct {
	pe         PendingEnrollment
	consumedAt *time.Time
}

type memPortalStore struct {
	mu      sync.Mutex
	invites map[string]*memInvite
	pending map[string]*memPending
}

func newMemPortalStore() *memPortalStore {
	return &memPortalStore{
		invites: make(map[string]*memInvite),
		pending: make(map[string]*memPending),
	}
}

func (m *memPortalStore) addInvite(code, tier string, expiresAt time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.invites[code] = &memInvite{code: code, tier: tier, expiresAt: expiresAt}
}

func (m *memPortalStore) expireInvite(code string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, inv := range m.invites {
		if strings.EqualFold(k, code) {
			inv.expiresAt = time.Now().Add(-time.Minute)
		}
	}
}

func (m *memPortalStore) findInviteLocked(code string) *memInvite {
	for k, inv := range m.invites {
		if strings.EqualFold(k, code) {
			return inv
		}
	}
	return nil
}

func (m *memPortalStore) Ping(context.Context) error { return nil }

func (m *memPortalStore) ValidateInvite(_ context.Context, code string) (string, error) {
	c := strings.ToLower(strings.TrimSpace(code))
	if c == "" {
		return "", nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	inv := m.findInviteLocked(c)
	if inv == nil || inv.usedAt != nil || !inv.expiresAt.After(time.Now()) {
		return "", ErrInviteInvalid
	}
	if _, ok := AllowedInviteTiers[inv.tier]; !ok {
		return "", ErrInviteInvalid
	}
	return inv.tier, nil
}

func (m *memPortalStore) CreatePendingEnrollment(_ context.Context, tokenHash string, pe PendingEnrollment) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pending[tokenHash] = &memPending{pe: pe}
	return nil
}

func (m *memPortalStore) ConsumePendingEnrollment(_ context.Context, tokenHash string) (PendingEnrollment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.pending[tokenHash]
	if !ok || p.consumedAt != nil || !p.pe.ExpiresAt.After(time.Now()) {
		return PendingEnrollment{}, ErrEnrollmentInvalid
	}
	out := p.pe
	if out.InviteCode != "" {
		if _, ok := AllowedInviteTiers[out.InviteTier]; !ok {
			return PendingEnrollment{}, ErrInviteInvalid
		}
		inv := m.findInviteLocked(out.InviteCode)
		if inv == nil || inv.usedAt != nil || !inv.expiresAt.After(time.Now()) {
			return PendingEnrollment{}, ErrInviteUnavailable
		}
		now := time.Now()
		inv.usedAt = &now
		inv.usedBy = out.Username
	}
	now := time.Now()
	p.consumedAt = &now
	return out, nil
}

func (m *memPortalStore) ClearPendingPassword(_ context.Context, tokenHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p, ok := m.pending[tokenHash]; ok {
		p.pe.PasswordEnc = ""
	}
	return nil
}

func (m *memPortalStore) ListActiveAppPasswords(context.Context, string) ([]AppPasswordRow, error) {
	return nil, nil
}
func (m *memPortalStore) CreateAppPassword(context.Context, string, string, string, string, string) error {
	return nil
}
func (m *memPortalStore) RevokeAppPassword(context.Context, string, string) (bool, error) {
	return false, nil
}
func (m *memPortalStore) ExportServiceHashes(context.Context, string) ([]AppPasswordRow, error) {
	return nil, nil
}

type fakeCreatedUser struct {
	username string
	email    string
	mailAddr string
	groups   []string
}

type fakeDir struct {
	mu    sync.Mutex
	users map[string]fakeCreatedUser
}

func newFakeDir() *fakeDir {
	return &fakeDir{users: make(map[string]fakeCreatedUser)}
}

func (d *fakeDir) UserExists(_ context.Context, username, email string) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, u := range d.users {
		if strings.EqualFold(u.username, username) || strings.EqualFold(u.email, email) {
			return true, nil
		}
	}
	return false, nil
}

func (d *fakeDir) CreateActiveUser(_ context.Context, username, _, email, mailAddr, _ string, groups []string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.users[username] = fakeCreatedUser{
		username: username,
		email:    email,
		mailAddr: mailAddr,
		groups:   slices.Clone(groups),
	}
	return nil
}

func (d *fakeDir) ListUserGroups(context.Context) (map[string][]string, error) {
	return nil, nil
}

type testHarness struct {
	srv     *Server
	handler http.Handler
	store   *memPortalStore
	dir     *fakeDir
	mu      sync.Mutex
	sent    map[string]string // email -> verifyURL
}

func newTestHarness(t *testing.T) *testHarness {
	t.Helper()
	store := newMemPortalStore()
	dir := newFakeDir()
	sealer, err := NewSealerFromHexKey(strings.Repeat("cd", 32))
	if err != nil {
		t.Fatal(err)
	}
	h := &testHarness{
		store: store,
		dir:   dir,
		sent:  make(map[string]string),
	}
	srv := NewServer(Config{
		PublicURL:     "https://auth.example.test",
		PortalURL:     "https://auth.example.test",
		MailDomain:    "nada.mu",
		EnrollmentTTL: 30 * time.Minute,
	}, testPolicy(t), store, dir, sealer, nil)
	srv.SendMail = func(to, _ string, verifyURL string) error {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.sent[to] = verifyURL
		return nil
	}
	h.srv = srv
	h.handler = srv.Routes()
	return h
}

func (h *testHarness) fetchCSRF(t *testing.T) *http.Cookie {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/enroll?lang=en", nil)
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /enroll status=%d", rec.Code)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == csrfCookieName {
			return c
		}
	}
	t.Fatal("missing csrf cookie")
	return nil
}

func (h *testHarness) postEnroll(t *testing.T, ip, lang, username, email, invite string) *httptest.ResponseRecorder {
	t.Helper()
	csrf := h.fetchCSRF(t)
	form := url.Values{
		"csrf":            {csrf.Value},
		"lang":            {lang},
		"username":        {username},
		"name":            {username},
		"email":           {email},
		"password":        {"correct-horse-battery"},
		"password_repeat": {"correct-horse-battery"},
		"invite":          {invite},
	}
	req := httptest.NewRequest(http.MethodPost, "/enroll?lang="+lang, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Real-IP", ip)
	req.AddCookie(csrf)
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec
}

func (h *testHarness) getVerify(verifyURL, lang string) *httptest.ResponseRecorder {
	u, _ := url.Parse(verifyURL)
	target := "/verify?token=" + url.QueryEscape(u.Query().Get("token")) + "&lang=" + lang
	req := httptest.NewRequest(http.MethodGet, target, nil)
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec
}

func TestEnrollGetPrefillsAndEscapesInvite(t *testing.T) {
	h := newTestHarness(t)
	req := httptest.NewRequest(http.MethodGet, `/enroll?lang=en&invite=ABC%22%3E%3Cscript%3E`, nil)
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "<script>alert") || strings.Contains(body, `value="ABC"><script>`) {
		t.Fatalf("invite parameter was not HTML-escaped: %s", body)
	}
	if !strings.Contains(body, `value="ABC&#34;&gt;&lt;script&gt;"`) {
		t.Fatalf("expected escaped invite value in form, got: %s", body)
	}
}

func TestEnrollAndVerifyWithoutInviteGetsUsersOnly(t *testing.T) {
	h := newTestHarness(t)
	rec := h.postEnroll(t, "10.0.0.1", "en", "alice", "alice@example.com", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /enroll status=%d body=%s", rec.Code, rec.Body.String())
	}
	vRec := h.getVerify(h.sent["alice@example.com"], "en")
	if vRec.Code != http.StatusOK {
		t.Fatalf("GET /verify status=%d body=%s", vRec.Code, vRec.Body.String())
	}
	u, ok := h.dir.users["alice"]
	if !ok {
		t.Fatal("alice not created")
	}
	if !slices.Equal(u.groups, []string{"Users"}) {
		t.Fatalf("groups=%v, want [Users]", u.groups)
	}
}

func TestEnrollRejectsInvalidExpiredUsedAndDisallowedTierInvites(t *testing.T) {
	h := newTestHarness(t)
	h.store.addInvite("expired-code", "community", time.Now().Add(-time.Hour))
	now := time.Now()
	h.store.invites["used-code"] = &memInvite{code: "used-code", tier: "members", expiresAt: now.Add(time.Hour), usedAt: &now, usedBy: "bob"}
	h.store.addInvite("admin-code", "authentik Admins", time.Now().Add(time.Hour))

	cases := []struct {
		name   string
		lang   string
		invite string
		want   string
	}{
		{"unknown_ru", "ru", "no-such-code", "Инвайт-код недействителен"},
		{"unknown_en", "en", "no-such-code", "Invitation code is invalid"},
		{"expired", "en", "expired-code", "Invitation code is invalid"},
		{"used", "en", "used-code", "Invitation code is invalid"},
		{"disallowed_tier", "en", "admin-code", "Invitation code is invalid"},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			email := fmt.Sprintf("u%d@example.com", i)
			rec := h.postEnroll(t, fmt.Sprintf("10.0.1.%d", i), tc.lang, fmt.Sprintf("user-%d", i), email, tc.invite)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status=%d, want 400", rec.Code)
			}
			if !strings.Contains(rec.Body.String(), tc.want) {
				t.Fatalf("body missing %q: %s", tc.want, rec.Body.String())
			}
			if _, mailed := h.sent[email]; mailed {
				t.Fatalf("verification mail should not be sent for rejected invite")
			}
		})
	}
}

func TestEnrollAndVerifyInviteCaseInsensitiveAndReplayRejected(t *testing.T) {
	h := newTestHarness(t)
	h.store.addInvite("MIXEDCASE1", "community", time.Now().Add(time.Hour))
	h.store.addInvite("memcode", "members", time.Now().Add(time.Hour))

	// Upper/mixed-case input with whitespace must match and clear password after verify.
	rec := h.postEnroll(t, "10.0.2.1", "ru", "carol", "carol@example.com", "  mixedcase1  ")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /enroll status=%d", rec.Code)
	}
	vRec := h.getVerify(h.sent["carol@example.com"], "ru")
	if vRec.Code != http.StatusOK {
		t.Fatalf("GET /verify status=%d body=%s", vRec.Code, vRec.Body.String())
	}
	if got := h.dir.users["carol"].groups; !slices.Equal(got, []string{"Users", "Community"}) {
		t.Fatalf("carol groups=%v, want [Users Community]", got)
	}
	// Replay of the same verify token must fail with 400.
	replay := h.getVerify(h.sent["carol@example.com"], "ru")
	if replay.Code != http.StatusBadRequest {
		t.Fatalf("replay status=%d, want 400", replay.Code)
	}

	// Members tier.
	rec2 := h.postEnroll(t, "10.0.2.2", "en", "dave", "dave@example.com", "MEMCODE")
	if rec2.Code != http.StatusOK {
		t.Fatalf("POST /enroll dave status=%d", rec2.Code)
	}
	vRec2 := h.getVerify(h.sent["dave@example.com"], "en")
	if vRec2.Code != http.StatusOK {
		t.Fatalf("GET /verify dave status=%d", vRec2.Code)
	}
	if got := h.dir.users["dave"].groups; !slices.Equal(got, []string{"Users", "Members"}) {
		t.Fatalf("dave groups=%v, want [Users Members]", got)
	}
	// Sealed password cleared.
	u, _ := url.Parse(h.sent["dave@example.com"])
	if got := h.store.pending[HashToken(u.Query().Get("token"))].pe.PasswordEnc; got != "" {
		t.Fatalf("expected sealed password cleared, got %q", got)
	}
}

func TestInviteDoubleEnrollSecondVerifyFailsWithoutSilentDowngrade(t *testing.T) {
	h := newTestHarness(t)
	h.store.addInvite("one-shot", "members", time.Now().Add(time.Hour))

	if r := h.postEnroll(t, "10.0.3.1", "ru", "first", "first@example.com", "one-shot"); r.Code != http.StatusOK {
		t.Fatalf("first enroll status=%d", r.Code)
	}
	if r := h.postEnroll(t, "10.0.3.2", "ru", "second", "second@example.com", "one-shot"); r.Code != http.StatusOK {
		t.Fatalf("second enroll status=%d", r.Code)
	}

	v1 := h.getVerify(h.sent["first@example.com"], "ru")
	if v1.Code != http.StatusOK {
		t.Fatalf("first verify status=%d", v1.Code)
	}
	if got := h.dir.users["first"].groups; !slices.Equal(got, []string{"Users", "Members"}) {
		t.Fatalf("first groups=%v, want [Users Members]", got)
	}

	v2 := h.getVerify(h.sent["second@example.com"], "ru")
	if v2.Code != http.StatusConflict {
		t.Fatalf("second verify status=%d, want 409", v2.Code)
	}
	if !strings.Contains(v2.Body.String(), "аккаунт не создан") {
		t.Fatalf("unexpected body: %s", v2.Body.String())
	}
	if _, created := h.dir.users["second"]; created {
		t.Fatal("second user MUST NOT be silently created without invite tier")
	}
}

func TestInviteExpiresBetweenEnrollAndVerify(t *testing.T) {
	h := newTestHarness(t)
	h.store.addInvite("soon-exp", "community", time.Now().Add(time.Hour))

	if r := h.postEnroll(t, "10.0.4.1", "en", "eve", "eve@example.com", "soon-exp"); r.Code != http.StatusOK {
		t.Fatalf("enroll status=%d", r.Code)
	}
	h.store.expireInvite("soon-exp")

	v := h.getVerify(h.sent["eve@example.com"], "en")
	if v.Code != http.StatusConflict {
		t.Fatalf("verify status=%d, want 409", v.Code)
	}
	if !strings.Contains(v.Body.String(), "no account was created") {
		t.Fatalf("unexpected body: %s", v.Body.String())
	}
	if _, created := h.dir.users["eve"]; created {
		t.Fatal("user MUST NOT be created when invite expired before verify")
	}
}

func TestInviteConcurrentVerifyAllowsExactlyOneWinner(t *testing.T) {
	h := newTestHarness(t)
	h.store.addInvite("race-code", "members", time.Now().Add(time.Hour))

	if r := h.postEnroll(t, "10.0.5.1", "en", "racer-a", "a@example.com", "race-code"); r.Code != http.StatusOK {
		t.Fatalf("enroll a status=%d", r.Code)
	}
	if r := h.postEnroll(t, "10.0.5.2", "en", "racer-b", "b@example.com", "race-code"); r.Code != http.StatusOK {
		t.Fatalf("enroll b status=%d", r.Code)
	}

	codes := make([]int, 2)
	var wg sync.WaitGroup
	urls := []string{h.sent["a@example.com"], h.sent["b@example.com"]}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			codes[idx] = h.getVerify(urls[idx], "en").Code
		}(i)
	}
	wg.Wait()
	slices.Sort(codes)
	if !slices.Equal(codes, []int{http.StatusOK, http.StatusConflict}) {
		t.Fatalf("concurrent verify codes=%v, want [200 409]", codes)
	}
	if len(h.dir.users) != 1 {
		t.Fatalf("expected exactly 1 created user, got %d (%v)", len(h.dir.users), h.dir.users)
	}
	for _, u := range h.dir.users {
		if !slices.Equal(u.groups, []string{"Users", "Members"}) {
			t.Fatalf("winner groups=%v, want [Users Members]", u.groups)
		}
	}
}

func TestInvitePostgresIntegration(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping PostgreSQL integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	store, err := OpenStore(ctx, dsn)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	prefix := fmt.Sprintf("itest-%d-", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = store.Pool.Exec(context.Background(), `DELETE FROM pending_enrollments WHERE username LIKE $1`, prefix+"%")
		_, _ = store.Pool.Exec(context.Background(), `DELETE FROM invites WHERE lower(code) LIKE $1`, prefix+"%")
	})

	// CreateInvite input validation.
	if err := store.CreateInvite(ctx, "   ", "community", "test", time.Hour); err == nil {
		t.Fatal("expected error for empty invite code")
	}
	if err := store.CreateInvite(ctx, prefix+"badtier", "authentik Admins", "test", time.Hour); err == nil {
		t.Fatal("expected error for disallowed tier")
	}
	if err := store.CreateInvite(ctx, prefix+"badttl", "community", "test", 0); err == nil {
		t.Fatal("expected error for zero ttl")
	}

	// Uppercase row inserted directly in DB must still validate case-insensitively.
	mixedCode := strings.ToUpper(prefix + "Mixed")
	if _, err := store.Pool.Exec(ctx, `INSERT INTO invites (code, tier, created_by, expires_at) VALUES ($1, 'community', 'test', now() + interval '1 hour')`, mixedCode); err != nil {
		t.Fatalf("insert mixed invite: %v", err)
	}
	if tier, err := store.ValidateInvite(ctx, strings.ToLower(mixedCode)); err != nil || tier != "community" {
		t.Fatalf("ValidateInvite(mixed) = (%q, %v), want (community, nil)", tier, err)
	}

	// Tampered tier row must be rejected on both ValidateInvite and ConsumePendingEnrollment.
	tampered := prefix + "tampered"
	if _, err := store.Pool.Exec(ctx, `INSERT INTO invites (code, tier, created_by, expires_at) VALUES ($1, 'authentik Admins', 'test', now() + interval '1 hour')`, tampered); err != nil {
		t.Fatalf("insert tampered invite: %v", err)
	}
	if _, err := store.ValidateInvite(ctx, tampered); !errors.Is(err, ErrInviteInvalid) {
		t.Fatalf("ValidateInvite(tampered) err=%v, want ErrInviteInvalid", err)
	}
	thTampered := HashToken(prefix + "tok-tampered")
	if err := store.CreatePendingEnrollment(ctx, thTampered, PendingEnrollment{
		Username: prefix + "tamper-u", DisplayName: "t", Email: prefix + "t@example.com",
		PasswordEnc: "enc", Locale: "en", InviteCode: tampered, InviteTier: "authentik Admins",
		ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreatePendingEnrollment tampered: %v", err)
	}
	if _, err := store.ConsumePendingEnrollment(ctx, thTampered); !errors.Is(err, ErrInviteInvalid) {
		t.Fatalf("ConsumePendingEnrollment(tampered) err=%v, want ErrInviteInvalid", err)
	}

	// Real concurrent PostgreSQL transaction race on one invite code.
	raceCode := prefix + "race"
	if err := store.CreateInvite(ctx, raceCode, "members", "test", time.Hour); err != nil {
		t.Fatalf("CreateInvite race: %v", err)
	}
	tokA, tokB := HashToken(prefix+"tok-a"), HashToken(prefix+"tok-b")
	for i, th := range []string{tokA, tokB} {
		if err := store.CreatePendingEnrollment(ctx, th, PendingEnrollment{
			Username: fmt.Sprintf("%sracer-%d", prefix, i), DisplayName: "r",
			Email: fmt.Sprintf("%sracer-%d@example.com", prefix, i), PasswordEnc: "sealed",
			Locale: "en", InviteCode: raceCode, InviteTier: "members",
			ExpiresAt: time.Now().Add(time.Hour),
		}); err != nil {
			t.Fatalf("CreatePendingEnrollment %d: %v", i, err)
		}
	}

	errs := make([]error, 2)
	results := make([]PendingEnrollment, 2)
	var wg sync.WaitGroup
	tokens := []string{tokA, tokB}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = store.ConsumePendingEnrollment(ctx, tokens[idx])
		}(i)
	}
	wg.Wait()

	var winners, losers int
	var loserHash string
	var winnerUser string
	for i := 0; i < 2; i++ {
		switch {
		case errs[i] == nil:
			winners++
			winnerUser = results[i].Username
			if results[i].InviteTier != "members" {
				t.Fatalf("winner tier=%q, want members", results[i].InviteTier)
			}
		case errors.Is(errs[i], ErrInviteUnavailable):
			losers++
			loserHash = tokens[i]
		default:
			t.Fatalf("unexpected error for racer %d: %v", i, errs[i])
		}
	}
	if winners != 1 || losers != 1 {
		t.Fatalf("winners=%d losers=%d, want 1/1 (errs=%v)", winners, losers, errs)
	}

	// Verify DB state: invite consumed by winner, loser's pending enrollment rolled back.
	var usedBy string
	if err := store.Pool.QueryRow(ctx, `SELECT used_by FROM invites WHERE code = $1`, raceCode).Scan(&usedBy); err != nil {
		t.Fatalf("query invite used_by: %v", err)
	}
	if usedBy != winnerUser {
		t.Fatalf("invite used_by=%q, want %q", usedBy, winnerUser)
	}
	var loserConsumed bool
	if err := store.Pool.QueryRow(ctx, `SELECT consumed_at IS NOT NULL FROM pending_enrollments WHERE token_hash = $1`, loserHash).Scan(&loserConsumed); err != nil {
		t.Fatalf("query loser pending: %v", err)
	}
	if loserConsumed {
		t.Fatal("loser pending_enrollment must remain unconsumed after transaction rollback")
	}
}
