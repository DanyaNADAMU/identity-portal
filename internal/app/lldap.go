package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	ldap "github.com/go-ldap/ldap/v3"
)

// DirectoryClient abstracts LLDAP so handlers stay unit-testable.
type DirectoryClient interface {
	UserExists(ctx context.Context, username, email string) (bool, error)
	CreateActiveUser(ctx context.Context, username, displayName, email, mailAddr, password string, groups []string) error
	ListUserGroups(ctx context.Context) (map[string][]string, error)
}

// LLDAPClient talks to LLDAP's HTTP GraphQL API for user/group CRUD and to
// LLDAP's LDAP endpoint (RFC 3062 Password Modify) to set passwords, because
// LLDAP intentionally has no plaintext HTTP password-set endpoint (uses OPAQUE).
type LLDAPClient struct {
	BaseURL  string
	LDAPURL  string
	BaseDN   string
	Username string
	Password string
	HTTP     *http.Client

	mu          sync.Mutex
	bearerToken string
	tokenExpiry time.Time
}

func NewLLDAPClient(baseURL, ldapURL, baseDN, username, password string) *LLDAPClient {
	return &LLDAPClient{
		BaseURL:  strings.TrimRight(baseURL, "/"),
		LDAPURL:  ldapURL,
		BaseDN:   baseDN,
		Username: username,
		Password: password,
		HTTP:     &http.Client{Timeout: 10 * time.Second},
	}
}

func (c *LLDAPClient) token(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.bearerToken != "" && time.Now().Before(c.tokenExpiry) {
		return c.bearerToken, nil
	}
	payload, _ := json.Marshal(map[string]string{
		"username": c.Username,
		"password": c.Password,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/auth/simple/login", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("lldap login: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("lldap login status %d: %s", resp.StatusCode, string(body))
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.Token == "" {
		return "", errors.New("lldap login returned empty token")
	}
	c.bearerToken = out.Token
	// LLDAP JWT tokens typically live 1 day; refresh conservatively.
	c.tokenExpiry = time.Now().Add(15 * time.Minute)
	return c.bearerToken, nil
}

func (c *LLDAPClient) graphql(ctx context.Context, query string, vars map[string]any, dst any) error {
	tok, err := c.token(ctx)
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{
		"query":     query,
		"variables": vars,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/graphql", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("lldap graphql: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		c.mu.Lock()
		c.bearerToken = ""
		c.mu.Unlock()
		return errors.New("lldap unauthorized")
	}
	var env struct {
		Data   json.RawMessage `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return fmt.Errorf("lldap decode: %w", err)
	}
	if len(env.Errors) > 0 {
		return fmt.Errorf("lldap graphql error: %s", env.Errors[0].Message)
	}
	if dst != nil && len(env.Data) > 0 {
		return json.Unmarshal(env.Data, dst)
	}
	return nil
}

func (c *LLDAPClient) UserExists(ctx context.Context, username, email string) (bool, error) {
	u := strings.ToLower(strings.TrimSpace(username))
	e := strings.ToLower(strings.TrimSpace(email))
	var res struct {
		Users []struct {
			ID    string `json:"id"`
			Email string `json:"email"`
		} `json:"users"`
	}
	err := c.graphql(ctx, `query { users { id email } }`, nil, &res)
	if err != nil {
		return false, err
	}
	for _, usr := range res.Users {
		if strings.ToLower(usr.ID) == u || (e != "" && strings.ToLower(usr.Email) == e) {
			return true, nil
		}
	}
	return false, nil
}

func (c *LLDAPClient) CreateActiveUser(ctx context.Context, username, displayName, email, mailAddr, password string, groups []string) error {
	// LLDAP sets email = external email, and custom attribute `mail` = <user>@<domain>
	// when the schema attribute exists; fallback gracefully to creating user + password + groups.
	var created struct {
		CreateUser struct {
			ID string `json:"id"`
		} `json:"createUser"`
	}
	err := c.graphql(ctx, `
		mutation($user: CreateUserInput!) {
			createUser(user: $user) { id }
		}
	`, map[string]any{
		"user": map[string]any{
			"id":          username,
			"email":       email,
			"displayName": displayName,
			"attributes": []map[string]any{
				{"name": "mailbox", "value": []string{mailAddr}},
			},
		},
	}, &created)
	if err != nil {
		return err
	}

	if err := c.setPassword(ctx, username, password); err != nil {
		return fmt.Errorf("set password for %s: %w", username, err)
	}

	var gRes struct {
		Groups []struct {
			ID          int    `json:"id"`
			DisplayName string `json:"displayName"`
		} `json:"groups"`
	}
	if err := c.graphql(ctx, `query { groups { id displayName } }`, nil, &gRes); err != nil {
		return fmt.Errorf("list groups: %w", err)
	}
	groupIDs := make(map[string]int, len(gRes.Groups))
	for _, g := range gRes.Groups {
		groupIDs[g.DisplayName] = g.ID
	}
	for _, name := range groups {
		gid, ok := groupIDs[name]
		if !ok {
			return fmt.Errorf("group %q not found in LLDAP", name)
		}
		if err := c.graphql(ctx, `
			mutation($uid: String!, $gid: Int!) {
				addUserToGroup(userId: $uid, groupId: $gid) { ok }
			}
		`, map[string]any{"uid": username, "gid": gid}, nil); err != nil {
			return fmt.Errorf("add %s to %s: %w", username, name, err)
		}
	}
	return nil
}

func (c *LLDAPClient) ListUserGroups(ctx context.Context) (map[string][]string, error) {
	var res struct {
		Users []struct {
			ID     string `json:"id"`
			Groups []struct {
				DisplayName string `json:"displayName"`
			} `json:"groups"`
		} `json:"users"`
	}
	if err := c.graphql(ctx, `query { users { id groups { displayName } } }`, nil, &res); err != nil {
		return nil, err
	}
	out := make(map[string][]string, len(res.Users))
	for _, u := range res.Users {
		if u.ID == "" {
			continue
		}
		groups := make([]string, 0, len(u.Groups))
		for _, g := range u.Groups {
			if g.DisplayName != "" {
				groups = append(groups, g.DisplayName)
			}
		}
		out[u.ID] = groups
	}
	return out, nil
}

func (c *LLDAPClient) setPassword(ctx context.Context, username, password string) error {
	_ = ctx
	conn, err := ldap.DialURL(c.LDAPURL)
	if err != nil {
		return fmt.Errorf("ldap dial %s: %w", c.LDAPURL, err)
	}
	defer func() { _ = conn.Close() }()
	conn.SetTimeout(10 * time.Second)

	adminDN := fmt.Sprintf("uid=%s,ou=people,%s", c.Username, c.BaseDN)
	if err := conn.Bind(adminDN, c.Password); err != nil {
		return fmt.Errorf("ldap bind admin: %w", err)
	}
	userDN := fmt.Sprintf("uid=%s,ou=people,%s", username, c.BaseDN)
	req := ldap.NewPasswordModifyRequest(userDN, "", password)
	if _, err := conn.PasswordModify(req); err != nil {
		return fmt.Errorf("ldap password modify for %s: %w", username, err)
	}
	return nil
}
