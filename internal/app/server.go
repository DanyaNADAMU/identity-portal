package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/smtp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Config struct {
	ListenAddr      string
	MetricsAddr     string
	PublicURL       string // e.g. https://auth.nada.mu
	PortalURL       string // e.g. https://auth.nada.mu/portal
	MailDomain      string // e.g. nada.mu
	SMTPHost        string
	SMTPPort        string
	SMTPUser        string
	SMTPPass        string
	SMTPFrom        string
	SMTPUseTLS      bool
	MailmapHookURL  string // e.g. http://10.88.0.1:8099/hook
	DovecotFile     string // e.g. /var/lib/identity-portal/dovecot/app-passwords
	TiersToken      string // bearer token for GET /api/v1/tiers (optional; disabled if empty)
	EnrollmentTTL   time.Duration
	TrustedProxy    bool // true when sitting behind nginx stripping Remote-* headers
	SecureCookies   bool
}

type Server struct {
	Cfg       Config
	Policy    *NamespacePolicy
	Store     PortalStore
	Directory DirectoryClient
	Sealer    *Sealer
	Log       *slog.Logger
	SendMail  func(to, lang, verifyURL string) error

	rateMu  sync.Mutex
	buckets map[string]*rateBucket

	enrollTotal   atomic.Uint64
	enrollErrors  atomic.Uint64
	verifyTotal   atomic.Uint64
	appPwCreated  atomic.Uint64
	appPwRevoked  atomic.Uint64
	smtpErrors    atomic.Uint64
	mailmapErrors atomic.Uint64
}

type rateBucket struct {
	tokens float64
	last   time.Time
}

func NewServer(cfg Config, policy *NamespacePolicy, store PortalStore, dir DirectoryClient, sealer *Sealer, log *slog.Logger) *Server {
	if cfg.EnrollmentTTL == 0 {
		cfg.EnrollmentTTL = 30 * time.Minute
	}
	if log == nil {
		log = slog.Default()
	}
	return &Server{
		Cfg:       cfg,
		Policy:    policy,
		Store:     store,
		Directory: dir,
		Sealer:    sealer,
		Log:       log,
		buckets:   make(map[string]*rateBucket),
	}
}

func (s *Server) allowRate(ip string, capacity float64, refillPerMin float64) bool {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	now := time.Now()
	b, ok := s.buckets[ip]
	if !ok {
		s.buckets[ip] = &rateBucket{tokens: capacity - 1, last: now}
		return true
	}
	elapsed := now.Sub(b.last).Minutes()
	b.tokens += elapsed * refillPerMin
	if b.tokens > capacity {
		b.tokens = capacity
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Real-IP"); xff != "" {
		return strings.TrimSpace(xff)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func detectLang(r *http.Request) string {
	if q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("lang"))); q == "en" || q == "ru" {
		return q
	}
	if al := strings.ToLower(r.Header.Get("Accept-Language")); al != "" {
		first := strings.Split(al, ",")[0]
		first = strings.TrimSpace(strings.Split(first, ";")[0])
		if strings.HasPrefix(first, "en") {
			return "en"
		}
	}
	return "ru"
}

var messages = map[string]map[string]string{
	"ru": {
		"title_enroll":            "Регистрация",
		"title_verify_ok":         "Почта подтверждена",
		"title_verify_sent":       "Проверьте почту",
		"title_app_pw":            "Пароли приложений",
		"username":                "Имя пользователя",
		"display_name":            "Отображаемое имя",
		"email":                   "Внешняя почта",
		"password":                "Пароль",
		"password_repeat":         "Повторите пароль",
		"invite":                  "Инвайт-код (необязательно)",
		"submit":                  "Зарегистрироваться",
		"verify_sent_body":        "Мы отправили ссылку подтверждения на ваш адрес. Перейдите по ней в течение 30 минут, чтобы активировать аккаунт.",
		"verify_ok_body":          "Аккаунт активирован. Теперь можно войти.",
		"login_link":              "Перейти ко входу",
		"username_required":       "Укажите имя пользователя.",
		"username_length":         "Имя должно быть от 3 до 32 символов.",
		"username_alphabet":       "Допустимы только латинские буквы, цифры и дефис.",
		"username_hyphen_edge":    "Имя не может начинаться или заканчиваться дефисом.",
		"username_hyphen_repeat":  "Двойной дефис запрещён.",
		"username_digits":         "Имя не может состоять только из цифр.",
		"username_reserved":       "Это имя зарезервировано.",
		"username_prefix":         "Этот префикс зарезервирован.",
		"email_required":          "Укажите корректную почту.",
		"email_incomplete":        "Неполный адрес почты.",
		"email_internal":          "Нельзя использовать внутренний домен почты.",
		"password_short":          "Пароль должен быть не короче 10 символов.",
		"password_mismatch":       "Пароли не совпадают.",
		"invalid_invite":          "Инвайт-код недействителен или уже использован.",
		"already_taken":           "Имя пользователя или почта уже заняты.",
		"rate_limited":            "Слишком много попыток. Подождите минуту.",
		"csrf_invalid":            "Сессия формы истекла. Обновите страницу.",
		"verify_invalid":          "Ссылка недействительна или истекла.",
		"verify_invite_used":      "Инвайт-код уже был использован или истёк — аккаунт не создан.",
		"internal_error":          "Внутренняя ошибка. Попробуйте позже.",
		"mail_subject":            "Подтвердите регистрацию",
		"app_pw_intro":            "Пароли приложений предназначены только для клиентов без поддержки SSO/MFA (IMAP, SMTP, ManageSieve, Mumble). Они генерируются автоматически и не совпадают с основным паролем.",
		"app_pw_service":          "Сервис",
		"app_pw_label":            "Устройство / название",
		"app_pw_create":           "Создать пароль",
		"app_pw_revoke":           "Отозвать",
		"app_pw_once":             "Сохраните этот пароль сейчас — он больше не будет показан:",
		"app_pw_empty":            "Активных паролей приложений нет.",
		"app_pw_label_required":   "Укажите название устройства.",
		"app_pw_service_invalid":  "Недопустимый сервис.",
	},
	"en": {
		"title_enroll":            "Sign up",
		"title_verify_ok":         "Email confirmed",
		"title_verify_sent":       "Check your inbox",
		"title_app_pw":            "App Passwords",
		"username":                "Username",
		"display_name":            "Display name",
		"email":                   "External email",
		"password":                "Password",
		"password_repeat":         "Repeat password",
		"invite":                  "Invitation code (optional)",
		"submit":                  "Create account",
		"verify_sent_body":        "We sent a confirmation link to your email address. Open it within 30 minutes to activate your account.",
		"verify_ok_body":          "Your account is now active. You can sign in.",
		"login_link":              "Go to sign in",
		"username_required":       "Username is required.",
		"username_length":         "Username must be 3 to 32 characters long.",
		"username_alphabet":       "Only lowercase letters, digits, and hyphens are allowed.",
		"username_hyphen_edge":    "Username cannot start or end with a hyphen.",
		"username_hyphen_repeat":  "Consecutive hyphens are not allowed.",
		"username_digits":         "Username cannot consist of digits only.",
		"username_reserved":       "This username is reserved.",
		"username_prefix":         "This prefix is reserved.",
		"email_required":          "Please enter a valid email address.",
		"email_incomplete":        "Email address looks incomplete.",
		"email_internal":          "Internal mail domain addresses are not allowed for sign-up.",
		"password_short":          "Password must be at least 10 characters.",
		"password_mismatch":       "Passwords do not match.",
		"invalid_invite":          "Invitation code is invalid or already used.",
		"already_taken":           "Username or email is already taken.",
		"rate_limited":            "Too many attempts. Please wait a minute.",
		"csrf_invalid":            "Form session expired. Please refresh.",
		"verify_invalid":          "Verification link is invalid or expired.",
		"verify_invite_used":      "This invitation code was already used or has expired — no account was created.",
		"internal_error":          "Internal error. Please try again later.",
		"mail_subject":            "Confirm your registration",
		"app_pw_intro":            "App Passwords are for clients without SSO/MFA support only (IMAP, SMTP, ManageSieve, Mumble). They are generated automatically and never match your primary password.",
		"app_pw_service":          "Service",
		"app_pw_label":            "Device / label",
		"app_pw_create":           "Generate password",
		"app_pw_revoke":           "Revoke",
		"app_pw_once":             "Copy this password now — it will not be shown again:",
		"app_pw_empty":            "No active app passwords.",
		"app_pw_label_required":   "Device label is required.",
		"app_pw_service_invalid":  "Invalid service.",
	},
}

func msg(lang, key string) string {
	if m, ok := messages[lang]; ok {
		if v, ok := m[key]; ok {
			return v
		}
	}
	return messages["en"][key]
}

const csrfCookieName = "ip_csrf"

func (s *Server) ensureCSRFCookie(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(csrfCookieName); err == nil && len(c.Value) >= 32 {
		return c.Value
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	val := hex.EncodeToString(b)
	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    val,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.Cfg.SecureCookies,
		MaxAge:   3600,
	})
	return val
}

func (s *Server) verifyCSRF(r *http.Request) bool {
	c, err := r.Cookie(csrfCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	form := r.FormValue("csrf")
	if form == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(form)) == 1
}

var enrollTmpl = template.Must(template.New("enroll").Parse(`<!doctype html>
<html lang="{{.Lang}}">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Title}}</title>
<style>
body{font-family:system-ui,-apple-system,sans-serif;background:#111318;color:#e8ecf1;display:flex;justify-content:center;padding:2rem 1rem}
.card{background:#1b1f27;border:1px solid #2a3140;border-radius:12px;max-width:440px;width:100%;padding:1.5rem}
h1{margin:0 0 1rem;font-size:1.35rem}
label{display:block;font-size:.9rem;margin:.85rem 0 .25rem;color:#c3cbd6}
input,select{width:100%;box-sizing:border-box;padding:.6rem .7rem;border-radius:8px;border:1px solid #353e50;background:#12151c;color:#e8ecf1;font-size:.95rem}
button{margin-top:1.1rem;width:100%;padding:.65rem;border:0;border-radius:8px;background:#3b82f6;color:#fff;font-size:1rem;cursor:pointer}
.err{background:#3b1f22;border:1px solid #8a3038;color:#ffd0d4;padding:.6rem .75rem;border-radius:8px;margin-bottom:1rem}
.ok{background:#173226;border:1px solid #2c7a57;color:#c8f7df;padding:.75rem;border-radius:8px;margin-bottom:1rem;word-break:break-all}
.pw{font-family:ui-monospace,monospace;font-size:1.05rem;font-weight:600;margin-top:.4rem}
.row{display:flex;justify-content:space-between;align-items:center;border-top:1px solid #2a3140;padding:.6rem 0;gap:.5rem}
.row form{margin:0}.row button{margin:0;width:auto;background:#8a3038;padding:.35rem .7rem;font-size:.85rem}
.lang{font-size:.8rem;float:right;color:#8fa0b8}.lang a{color:#8fa0b8}
</style>
</head>
<body><div class="card">
<div class="lang"><a href="?lang=ru">RU</a> · <a href="?lang=en">EN</a></div>
<h1>{{.Title}}</h1>
{{if .Error}}<div class="err">{{.Error}}</div>{{end}}
{{if .Success}}<div class="ok">{{.Success}}</div>{{end}}
{{if .Body}}<p>{{.Body}}</p>{{end}}
{{if .Link}}<p><a style="color:#60a5fa" href="{{.Link}}">{{.LinkText}}</a></p>{{end}}
{{if .ShowForm}}
<form method="post" action="">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="lang" value="{{.Lang}}">
<label>{{.T.username}}</label><input name="username" required autocomplete="username" value="{{.Username}}">
<label>{{.T.display_name}}</label><input name="name" required value="{{.Name}}">
<label>{{.T.email}}</label><input name="email" type="email" required autocomplete="email" value="{{.Email}}">
<label>{{.T.password}}</label><input name="password" type="password" required autocomplete="new-password">
<label>{{.T.password_repeat}}</label><input name="password_repeat" type="password" required autocomplete="new-password">
<label>{{.T.invite}}</label><input name="invite" value="{{.Invite}}">
<button type="submit">{{.T.submit}}</button>
</form>
{{end}}
</div></body></html>`))

var appPwTmpl = template.Must(template.New("apppw").Parse(`<!doctype html>
<html lang="{{.Lang}}">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.T.title_app_pw}}</title>
<style>
body{font-family:system-ui,-apple-system,sans-serif;background:#111318;color:#e8ecf1;display:flex;justify-content:center;padding:2rem 1rem}
.card{background:#1b1f27;border:1px solid #2a3140;border-radius:12px;max-width:560px;width:100%;padding:1.5rem}
h1{margin:0 0 .5rem;font-size:1.35rem}
p.intro{color:#aeb8c6;font-size:.9rem;margin-top:0}
label{display:block;font-size:.9rem;margin:.7rem 0 .2rem;color:#c3cbd6}
input,select{width:100%;box-sizing:border-box;padding:.55rem .7rem;border-radius:8px;border:1px solid #353e50;background:#12151c;color:#e8ecf1}
button{margin-top:.9rem;padding:.55rem 1rem;border:0;border-radius:8px;background:#3b82f6;color:#fff;cursor:pointer}
.err{background:#3b1f22;border:1px solid #8a3038;color:#ffd0d4;padding:.6rem .75rem;border-radius:8px;margin-bottom:1rem}
.ok{background:#173226;border:1px solid #2c7a57;color:#c8f7df;padding:.75rem;border-radius:8px;margin-bottom:1rem}
.pw{font-family:ui-monospace,monospace;font-size:1.1rem;font-weight:700;letter-spacing:.03em;margin-top:.4rem;user-select:all}
.row{display:flex;justify-content:space-between;align-items:center;border-top:1px solid #2a3140;padding:.6rem 0;gap:.75rem}
.row button{margin:0;background:#8a3038;padding:.35rem .7rem;font-size:.85rem}
.meta{font-size:.85rem;color:#aeb8c6}
</style>
</head>
<body><div class="card">
<h1>{{.T.title_app_pw}} — {{.User}}</h1>
<p class="intro">{{.T.app_pw_intro}}</p>
{{if .Error}}<div class="err">{{.Error}}</div>{{end}}
{{if .Generated}}<div class="ok">{{.T.app_pw_once}}<div class="pw">{{.Generated}}</div></div>{{end}}
<form method="post" action="">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>{{.T.app_pw_service}}</label>
<select name="service"><option value="mail">mail (IMAP/SMTP/Sieve)</option><option value="mumble">mumble</option></select>
<label>{{.T.app_pw_label}}</label>
<input name="label" required maxlength="64" placeholder="Thunderbird / Phone">
<button type="submit">{{.T.app_pw_create}}</button>
</form>
<div style="margin-top:1.25rem">
{{if .Rows}}
{{range .Rows}}
<div class="row">
<div><strong>{{.Service}}</strong> — {{.DeviceLabel}}<div class="meta">{{.CreatedAt.Format "2006-01-02 15:04"}}</div></div>
<form method="post" action="/app-passwords/revoke">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="id" value="{{.ID}}">
<button type="submit">{{$.T.app_pw_revoke}}</button>
</form>
</div>
{{end}}
{{else}}<p class="meta">{{.T.app_pw_empty}}</p>{{end}}
</div>
</div></body></html>`))

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /api/v1/tiers", s.handleTiers)
	mux.HandleFunc("GET /enroll", s.handleEnrollGet)
	mux.HandleFunc("POST /enroll", s.handleEnrollPost)
	mux.HandleFunc("GET /verify", s.handleVerify)
	mux.HandleFunc("GET /app-passwords", s.handleAppPasswordsGet)
	mux.HandleFunc("POST /app-passwords", s.handleAppPasswordsPost)
	mux.HandleFunc("POST /app-passwords/revoke", s.handleAppPasswordsRevoke)
	return mux
}

func (s *Server) MetricsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		fmt.Fprintf(w, "identity_portal_enroll_total %d\n", s.enrollTotal.Load())
		fmt.Fprintf(w, "identity_portal_enroll_errors_total %d\n", s.enrollErrors.Load())
		fmt.Fprintf(w, "identity_portal_verify_total %d\n", s.verifyTotal.Load())
		fmt.Fprintf(w, "identity_portal_app_passwords_created_total %d\n", s.appPwCreated.Load())
		fmt.Fprintf(w, "identity_portal_app_passwords_revoked_total %d\n", s.appPwRevoked.Load())
		fmt.Fprintf(w, "identity_portal_smtp_errors_total %d\n", s.smtpErrors.Load())
		fmt.Fprintf(w, "identity_portal_mailmap_errors_total %d\n", s.mailmapErrors.Load())
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if s.Store != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := s.Store.Ping(ctx); err != nil {
			http.Error(w, "db down", http.StatusServiceUnavailable)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func (s *Server) handleTiers(w http.ResponseWriter, r *http.Request) {
	if s.Cfg.TiersToken == "" {
		http.Error(w, "not configured", http.StatusNotFound)
		return
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if !strings.HasPrefix(auth, prefix) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	tok := strings.TrimSpace(strings.TrimPrefix(auth, prefix))
	if subtle.ConstantTimeCompare([]byte(tok), []byte(s.Cfg.TiersToken)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	userGroups, err := s.Directory.ListUserGroups(ctx)
	if err != nil {
		s.Log.Error("list user groups failed", "err", err)
		http.Error(w, "directory error", http.StatusBadGateway)
		return
	}
	tiers := make(map[string]string, len(userGroups))
	for user, groups := range userGroups {
		hasAdmin, hasMembers, hasCommunity := false, false, false
		for _, g := range groups {
			switch g {
			case "authentik Admins":
				hasAdmin = true
			case "Members":
				hasMembers = true
			case "Community":
				hasCommunity = true
			}
		}
		switch {
		case hasAdmin:
			tiers[user] = "admin"
		case hasMembers:
			tiers[user] = "members"
		case hasCommunity:
			tiers[user] = "community"
		default:
			tiers[user] = "none"
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"tiers": tiers})
}

func (s *Server) handleEnrollGet(w http.ResponseWriter, r *http.Request) {
	lang := detectLang(r)
	csrf := s.ensureCSRFCookie(w, r)
	_ = enrollTmpl.Execute(w, map[string]any{
		"Lang": lang, "Title": msg(lang, "title_enroll"), "T": messages[lang],
		"CSRF": csrf, "ShowForm": true, "Invite": r.URL.Query().Get("invite"),
	})
}

func (s *Server) handleEnrollPost(w http.ResponseWriter, r *http.Request) {
	s.enrollTotal.Add(1)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	lang := detectLang(r)
	if v := r.FormValue("lang"); v == "en" || v == "ru" {
		lang = v
	}
	csrf := s.ensureCSRFCookie(w, r)
	renderErr := func(status int, key string) {
		s.enrollErrors.Add(1)
		w.WriteHeader(status)
		_ = enrollTmpl.Execute(w, map[string]any{
			"Lang": lang, "Title": msg(lang, "title_enroll"), "T": messages[lang],
			"CSRF": csrf, "ShowForm": true, "Error": msg(lang, key),
			"Username": r.FormValue("username"), "Name": r.FormValue("name"),
			"Email": r.FormValue("email"), "Invite": r.FormValue("invite"),
		})
	}
	if !s.allowRate(clientIP(r), 10, 5) {
		renderErr(http.StatusTooManyRequests, "rate_limited")
		return
	}
	if !s.verifyCSRF(r) {
		renderErr(http.StatusForbidden, "csrf_invalid")
		return
	}

	username, uErr := s.Policy.ValidateUsername(r.FormValue("username"))
	if uErr != "" {
		renderErr(http.StatusBadRequest, uErr)
		return
	}
	displayName := strings.TrimSpace(r.FormValue("name"))
	if displayName == "" {
		displayName = username
	}
	email, eErr := ValidateExternalEmail(r.FormValue("email"), s.Cfg.MailDomain)
	if eErr != "" {
		renderErr(http.StatusBadRequest, eErr)
		return
	}
	pw := r.FormValue("password")
	pwRepeat := r.FormValue("password_repeat")
	if len(pw) < 10 {
		renderErr(http.StatusBadRequest, "password_short")
		return
	}
	if pw != pwRepeat {
		renderErr(http.StatusBadRequest, "password_mismatch")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	inviteCode := strings.ToLower(strings.TrimSpace(r.FormValue("invite")))
	inviteTier, err := s.Store.ValidateInvite(ctx, inviteCode)
	if err != nil {
		renderErr(http.StatusBadRequest, "invalid_invite")
		return
	}

	exists, err := s.Directory.UserExists(ctx, username, email)
	if err != nil {
		s.Log.Error("directory lookup failed", "err", err)
		renderErr(http.StatusInternalServerError, "internal_error")
		return
	}
	if exists {
		renderErr(http.StatusConflict, "already_taken")
		return
	}

	sealedPw, err := s.Sealer.Seal(pw)
	if err != nil {
		s.Log.Error("seal password failed", "err", err)
		renderErr(http.StatusInternalServerError, "internal_error")
		return
	}
	token, err := GenerateToken()
	if err != nil {
		renderErr(http.StatusInternalServerError, "internal_error")
		return
	}
	err = s.Store.CreatePendingEnrollment(ctx, HashToken(token), PendingEnrollment{
		Username:    username,
		DisplayName: displayName,
		Email:       email,
		PasswordEnc: sealedPw,
		Locale:      lang,
		InviteCode:  inviteCode,
		InviteTier:  inviteTier,
		ExpiresAt:   time.Now().Add(s.Cfg.EnrollmentTTL),
	})
	if err != nil {
		s.Log.Error("store pending enrollment failed", "err", err)
		renderErr(http.StatusInternalServerError, "internal_error")
		return
	}

	verifyURL := strings.TrimRight(s.Cfg.PortalURL, "/") + "/verify?token=" + token + "&lang=" + lang
	sendMail := s.sendVerificationMail
	if s.SendMail != nil {
		sendMail = s.SendMail
	}
	if err := sendMail(email, lang, verifyURL); err != nil {
		s.smtpErrors.Add(1)
		s.Log.Error("smtp send failed", "err", err)
		renderErr(http.StatusBadGateway, "internal_error")
		return
	}

	_ = enrollTmpl.Execute(w, map[string]any{
		"Lang": lang, "Title": msg(lang, "title_verify_sent"), "T": messages[lang],
		"Body": msg(lang, "verify_sent_body"), "ShowForm": false,
	})
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	lang := detectLang(r)
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	if token == "" {
		w.WriteHeader(http.StatusBadRequest)
		_ = enrollTmpl.Execute(w, map[string]any{
			"Lang": lang, "Title": msg(lang, "title_enroll"), "T": messages[lang],
			"Error": msg(lang, "verify_invalid"), "ShowForm": false,
		})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	pe, err := s.Store.ConsumePendingEnrollment(ctx, HashToken(token))
	if err != nil {
		if errors.Is(err, ErrInviteUnavailable) || errors.Is(err, ErrInviteInvalid) {
			w.WriteHeader(http.StatusConflict)
			_ = enrollTmpl.Execute(w, map[string]any{
				"Lang": lang, "Title": msg(lang, "title_enroll"), "T": messages[lang],
				"Error": msg(lang, "verify_invite_used"), "ShowForm": false,
			})
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_ = enrollTmpl.Execute(w, map[string]any{
			"Lang": lang, "Title": msg(lang, "title_enroll"), "T": messages[lang],
			"Error": msg(lang, "verify_invalid"), "ShowForm": false,
		})
		return
	}
	pw, err := s.Sealer.Open(pe.PasswordEnc)
	if err != nil {
		s.Log.Error("open sealed password failed", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	groups := []string{"Users"}
	if pe.InviteTier != "" {
		gName, ok := AllowedInviteTiers[pe.InviteTier]
		if !ok {
			s.Log.Error("invalid invite tier on verified enrollment", "username", pe.Username, "tier", pe.InviteTier)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		groups = append(groups, gName)
	}
	mailAddr := pe.Username + "@" + strings.ToLower(s.Cfg.MailDomain)
	if err := s.Directory.CreateActiveUser(ctx, pe.Username, pe.DisplayName, pe.Email, mailAddr, pw, groups); err != nil {
		s.Log.Error("lldap create user failed", "err", err, "username", pe.Username, "has_invite", pe.InviteCode != "")
		http.Error(w, "account creation failed", http.StatusInternalServerError)
		return
	}
	// Clear sealed password copy immediately after provisioning.
	_ = s.Store.ClearPendingPassword(ctx, HashToken(token))
	s.verifyTotal.Add(1)
	s.triggerMailmapHook(ctx)

	_ = enrollTmpl.Execute(w, map[string]any{
		"Lang": pe.Locale, "Title": msg(pe.Locale, "title_verify_ok"), "T": messages[pe.Locale],
		"Body": msg(pe.Locale, "verify_ok_body"), "Link": s.Cfg.PublicURL, "LinkText": msg(pe.Locale, "login_link"),
		"ShowForm": false,
	})
}

func (s *Server) authenticatedUser(r *http.Request) string {
	// Only trusted behind nginx auth_request which strips client Remote-* headers.
	u := strings.ToLower(strings.TrimSpace(r.Header.Get("Remote-User")))
	if !s.Cfg.TrustedProxy {
		return ""
	}
	return u
}

func (s *Server) handleAppPasswordsGet(w http.ResponseWriter, r *http.Request) {
	user := s.authenticatedUser(r)
	if user == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	lang := detectLang(r)
	csrf := s.ensureCSRFCookie(w, r)
	rows, err := s.Store.ListActiveAppPasswords(r.Context(), user)
	if err != nil {
		s.Log.Error("list app passwords failed", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	_ = appPwTmpl.Execute(w, map[string]any{
		"Lang": lang, "T": messages[lang], "User": user, "CSRF": csrf, "Rows": rows,
	})
}

func (s *Server) handleAppPasswordsPost(w http.ResponseWriter, r *http.Request) {
	user := s.authenticatedUser(r)
	if user == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	lang := detectLang(r)
	csrf := s.ensureCSRFCookie(w, r)
	if !s.verifyCSRF(r) {
		http.Error(w, msg(lang, "csrf_invalid"), http.StatusForbidden)
		return
	}
	service := strings.ToLower(strings.TrimSpace(r.FormValue("service")))
	label := strings.TrimSpace(r.FormValue("label"))
	var errMsg string
	if !AllowedAppPasswordServices[service] {
		errMsg = msg(lang, "app_pw_service_invalid")
	} else if label == "" || len(label) > 64 {
		errMsg = msg(lang, "app_pw_label_required")
	}
	var generated string
	if errMsg == "" {
		pw, err := GenerateAppPassword()
		if err != nil {
			http.Error(w, "rng failed", http.StatusInternalServerError)
			return
		}
		hash, err := HashArgon2idPHC(NormalizeAppPassword(pw))
		if err != nil {
			http.Error(w, "hash failed", http.StatusInternalServerError)
			return
		}
		idBytes := make([]byte, 8)
		_, _ = rand.Read(idBytes)
		id := hex.EncodeToString(idBytes)
		if err := s.Store.CreateAppPassword(r.Context(), id, user, service, label, hash); err != nil {
			s.Log.Error("create app password failed", "err", err)
			http.Error(w, "db failed", http.StatusInternalServerError)
			return
		}
		if service == "mail" && s.Cfg.DovecotFile != "" {
			if err := s.ExportDovecotMailPasswords(r.Context()); err != nil {
				s.Log.Error("export dovecot passwords failed", "err", err)
				http.Error(w, "export failed", http.StatusInternalServerError)
				return
			}
		}
		generated = pw
		s.appPwCreated.Add(1)
	}
	rows, _ := s.Store.ListActiveAppPasswords(r.Context(), user)
	_ = appPwTmpl.Execute(w, map[string]any{
		"Lang": lang, "T": messages[lang], "User": user, "CSRF": csrf,
		"Rows": rows, "Error": errMsg, "Generated": generated,
	})
}

func (s *Server) handleAppPasswordsRevoke(w http.ResponseWriter, r *http.Request) {
	user := s.authenticatedUser(r)
	if user == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if !s.verifyCSRF(r) {
		http.Error(w, "csrf invalid", http.StatusForbidden)
		return
	}
	id := strings.TrimSpace(r.FormValue("id"))
	if ok, err := s.Store.RevokeAppPassword(r.Context(), id, user); err != nil {
		s.Log.Error("revoke failed", "err", err)
		http.Error(w, "db failed", http.StatusInternalServerError)
		return
	} else if ok {
		s.appPwRevoked.Add(1)
		if s.Cfg.DovecotFile != "" {
			if err := s.ExportDovecotMailPasswords(r.Context()); err != nil {
				s.Log.Error("export dovecot passwords after revoke failed", "err", err)
				http.Error(w, "export failed", http.StatusInternalServerError)
				return
			}
		}
	}
	http.Redirect(w, r, "/app-passwords", http.StatusSeeOther)
}

func (s *Server) ExportDovecotMailPasswords(ctx context.Context) error {
	rows, err := s.Store.ExportServiceHashes(ctx, "mail")
	if err != nil {
		return err
	}
	return WriteDovecotAppPasswordsFile(s.Cfg.DovecotFile, rows)
}

func (s *Server) sendVerificationMail(to, lang, verifyURL string) error {
	addr := net.JoinHostPort(s.Cfg.SMTPHost, s.Cfg.SMTPPort)
	subject := msg(lang, "mail_subject")
	var body string
	if lang == "ru" {
		body = fmt.Sprintf("Для активации аккаунта перейдите по ссылке (действует 30 минут):\n\n%s\n", verifyURL)
	} else {
		body = fmt.Sprintf("Open this link within 30 minutes to activate your account:\n\n%s\n", verifyURL)
	}
	raw := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: =?UTF-8?B?%s?=\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s",
		s.Cfg.SMTPFrom, to, encodeB64(subject), body)

	c, err := smtp.Dial(addr)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if s.Cfg.SMTPUseTLS {
		if err := c.StartTLS(&tls.Config{ServerName: s.Cfg.SMTPHost, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	}
	if s.Cfg.SMTPUser != "" {
		auth := smtp.PlainAuth("", s.Cfg.SMTPUser, s.Cfg.SMTPPass, s.Cfg.SMTPHost)
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.Mail(s.Cfg.SMTPFrom); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	wc, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := wc.Write([]byte(raw)); err != nil {
		_ = wc.Close()
		return err
	}
	if err := wc.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func encodeB64(s string) string {
	var buf bytes.Buffer
	const table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	b := []byte(s)
	for i := 0; i < len(b); i += 3 {
		var v uint32
		rem := len(b) - i
		v |= uint32(b[i]) << 16
		if rem > 1 {
			v |= uint32(b[i+1]) << 8
		}
		if rem > 2 {
			v |= uint32(b[i+2])
		}
		buf.WriteByte(table[(v>>18)&0x3f])
		buf.WriteByte(table[(v>>12)&0x3f])
		if rem > 1 {
			buf.WriteByte(table[(v>>6)&0x3f])
		} else {
			buf.WriteByte('=')
		}
		if rem > 2 {
			buf.WriteByte(table[v&0x3f])
		} else {
			buf.WriteByte('=')
		}
	}
	return buf.String()
}

func (s *Server) triggerMailmapHook(ctx context.Context) {
	if s.Cfg.MailmapHookURL == "" {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.Cfg.MailmapHookURL, bytes.NewReader([]byte(`{"source":"identity-portal"}`)))
	if err != nil {
		s.mailmapErrors.Add(1)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		s.mailmapErrors.Add(1)
		s.Log.Warn("mailmap hook failed", "err", err)
		return
	}
	_ = resp.Body.Close()
}
