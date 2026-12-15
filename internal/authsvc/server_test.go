package authsvc

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestHomeSignInAndSignOut(t *testing.T) {
	store, _ := testStore(t)
	// Direct sign-in does not require registered callback sites or roles.
	if _, err := store.db.Exec("DELETE FROM sites; DELETE FROM credential_roles"); err != nil {
		t.Fatal(err)
	}
	service, err := NewServer(store, strings.Repeat("k", 32))
	if err != nil {
		t.Fatal(err)
	}
	handler := service.Handler()
	request := func(method string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "/", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	checkPage := func(w *httptest.ResponseRecorder, signedIn bool) {
		t.Helper()
		page := w.Body.String()
		if w.Code != http.StatusOK || !strings.Contains(page, `action="/"`) {
			t.Fatalf("home page = %d %s", w.Code, page)
		}
		if strings.Contains(page, `name="password"`) == signedIn || strings.Contains(page, ">Sign out</button>") != signedIn {
			t.Fatalf("wrong home page for signedIn=%t: %s", signedIn, page)
		}
		_, after, _ := strings.Cut(page, "<style>")
		style, _, _ := strings.Cut(after, "</style>")
		digest := sha256.Sum256([]byte(style))
		if !strings.Contains(w.Header().Get("Content-Security-Policy"), "style-src 'sha256-"+base64.StdEncoding.EncodeToString(digest[:])+"'") || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
			t.Fatal("missing page security headers")
		}
	}
	page := request(http.MethodGet, nil)
	checkPage(page, false)
	csrf := findCookie(t, page.Result().Cookies(), "__Host-auth_csrf")
	form := url.Values{"csrf": {csrf.Value}, "username": {"alice"}, "password": {"wrong"}}
	if w := request(http.MethodPost, form); w.Code != http.StatusBadRequest {
		t.Fatalf("sign-in without CSRF = %d", w.Code)
	}
	if w := request(http.MethodPost, form, csrf); w.Code != http.StatusUnauthorized {
		t.Fatalf("incorrect password = %d", w.Code)
	}
	form.Set("password", "correct horse battery staple")
	signedIn := request(http.MethodPost, form, csrf)
	if signedIn.Code != http.StatusSeeOther || signedIn.Header().Get("Location") != "/" {
		t.Fatalf("sign-in = %d %s", signedIn.Code, signedIn.Body.String())
	}
	sso := findCookie(t, signedIn.Result().Cookies(), "__Host-auth_sso")
	if !sso.Secure || !sso.HttpOnly || sso.Path != "/" || sso.SameSite != http.SameSiteLaxMode {
		t.Fatalf("insecure session cookie: %+v", sso)
	}
	page = request(http.MethodGet, nil, sso)
	checkPage(page, true)
	if _, _, err := store.Session(sso.Value); err != nil {
		t.Fatalf("GET revoked the session: %v", err)
	}
	csrf = findCookie(t, page.Result().Cookies(), "__Host-auth_csrf")
	form = url.Values{"action": {"logout"}, "csrf": {csrf.Value}}
	if w := request(http.MethodPost, form, sso); w.Code != http.StatusBadRequest {
		t.Fatalf("sign-out without CSRF = %d", w.Code)
	}
	if _, _, err := store.Session(sso.Value); err != nil {
		t.Fatalf("invalid POST revoked the session: %v", err)
	}
	signedOut := request(http.MethodPost, form, csrf, sso)
	if signedOut.Code != http.StatusSeeOther || signedOut.Header().Get("Location") != "/" {
		t.Fatalf("sign-out = %d %s", signedOut.Code, signedOut.Body.String())
	}
	if cookie := findCookie(t, signedOut.Result().Cookies(), "__Host-auth_sso"); cookie.MaxAge >= 0 {
		t.Fatal("sign-out did not clear the cookie")
	}
	if _, _, err := store.Session(sso.Value); err == nil {
		t.Fatal("sign-out retained the session")
	}
	checkPage(request(http.MethodGet, nil), false)
	checkPage(request(http.MethodGet, nil, sso), false)
	if w := request(http.MethodPost, url.Values{"action": {"unknown"}}); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown action = %d", w.Code)
	}
}

func TestHomeSessionStatesAndFailures(t *testing.T) {
	store, id := testStore(t)
	service, err := NewServer(store, strings.Repeat("k", 32))
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := store.CreateSession(id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec("UPDATE sessions SET expires_at=? WHERE token=?", time.Now().Add(-time.Minute).Unix(), token); err != nil {
		t.Fatal(err)
	}
	handler := service.Handler()
	for _, value := range []string{"", "unknown-session", token} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.AddCookie(&http.Cookie{Name: "__Host-auth_sso", Value: value})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `name="password"`) {
			t.Fatalf("invalid session home = %d %s", w.Code, w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/unknown", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown path = %d", w.Code)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: "__Host-auth_sso", Value: "session"})
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable store = %d", w.Code)
	}
}

func TestHomeSignInRateLimit(t *testing.T) {
	store, _ := testStore(t)
	service, err := NewServer(store, strings.Repeat("k", 32))
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	service.limiter.counts[clientIP(r)] = rateEntry{count: 10, reset: time.Now().Add(time.Minute)}
	form := url.Values{"csrf": {"token"}, "username": {"alice"}, "password": {"correct horse battery staple"}}
	r = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: "__Host-auth_csrf", Value: "token"})
	w := httptest.NewRecorder()
	service.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("rate-limited sign-in = %d", w.Code)
	}
}

func TestBrowserSignInSSOCodeExchangeAndTrustedBoundary(t *testing.T) {
	store, _ := testStore(t)
	if _, err := store.db.Exec("DELETE FROM sites"); err != nil {
		t.Fatal(err)
	}
	if err := store.RegisterSite("https://*.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := store.AddRole("unassigned"); err != nil {
		t.Fatal(err)
	}
	service, err := NewServer(store, strings.Repeat("k", 32))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(service.Handler())
	defer server.Close()
	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	verifier, err := randomToken(32)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(verifier))
	state, err := randomToken(32)
	if err != nil {
		t.Fatal(err)
	}
	login := loginRequest{Callback: "https://app.example.com/_caddy_auth/callback", Site: "https://app.example.com", State: state, Challenge: base64.RawURLEncoding.EncodeToString(digest[:]), Role: "accounting", TTL: 3600}
	encoded, _ := json.Marshal(login)
	query := url.Values{"callback": {login.Callback}, "site": {login.Site}, "state": {login.State}, "challenge": {login.Challenge}, "role": {login.Role}, "ttl": {"3600"}}
	response, err := client.Get(server.URL + "/login?" + query.Encode())
	if err != nil {
		t.Fatal(err)
	}
	page := readBody(t, response)
	if response.StatusCode != http.StatusOK || !strings.Contains(page, "autocomplete=\"current-password\"") {
		t.Fatalf("sign-in page status %d", response.StatusCode)
	}
	_, afterStyle, hasStyle := strings.Cut(page, "<style>")
	styles, _, hasEndStyle := strings.Cut(afterStyle, "</style>")
	styleDigest := sha256.Sum256([]byte(styles))
	stylePolicy := "style-src 'sha256-" + base64.StdEncoding.EncodeToString(styleDigest[:]) + "'"
	if !hasStyle || !hasEndStyle || !strings.Contains(page, "name=\"viewport\"") || !strings.Contains(styles, ":focus-visible") || !strings.Contains(response.Header.Get("Content-Security-Policy"), stylePolicy) {
		t.Fatal("responsive login styling is missing or blocked by its content security policy")
	}
	var csrf string
	for _, cookie := range response.Cookies() {
		if cookie.Name == "__Host-auth_csrf" {
			csrf = cookie.Value
			if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
				t.Fatalf("CSRF cookie attributes: %+v", cookie)
			}
		}
	}
	if csrf == "" {
		t.Fatal("missing CSRF cookie")
	}
	response.Body.Close()
	form := url.Values{"csrf": {csrf}, "request": {string(encoded)}, "username": {"alice"}, "password": {"correct horse battery staple"}}
	invalidPost, _ := http.NewRequest(http.MethodPost, server.URL+"/login", strings.NewReader(form.Encode()))
	invalidPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	invalidResponse, err := client.Do(invalidPost)
	if err != nil {
		t.Fatal(err)
	}
	if invalidResponse.StatusCode != http.StatusBadRequest {
		t.Fatalf("login without CSRF status %d", invalidResponse.StatusCode)
	}
	invalidResponse.Body.Close()
	post, _ := http.NewRequest(http.MethodPost, server.URL+"/login", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: "__Host-auth_csrf", Value: csrf})
	response, err = client.Do(post)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-in status %d", response.StatusCode)
	}
	callback, err := url.Parse(response.Header.Get("Location"))
	if err != nil || callback.Host != "app.example.com" || callback.Path != "/_caddy_auth/callback" || callback.Query().Get("state") != login.State {
		t.Fatalf("callback location %q", response.Header.Get("Location"))
	}
	var sso string
	for _, cookie := range response.Cookies() {
		if cookie.Name == "__Host-auth_sso" {
			sso = cookie.Value
			if cookie.Path != "/" || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode {
				t.Fatalf("SSO cookie attributes: %+v", cookie)
			}
		}
	}
	response.Body.Close()
	if sso == "" {
		t.Fatal("missing SSO cookie")
	}

	login.State, err = randomToken(32)
	if err != nil {
		t.Fatal(err)
	}
	query.Set("state", login.State)
	getURL := server.URL + "/login?" + query.Encode()
	get, _ := http.NewRequest(http.MethodGet, getURL, nil)
	get.AddCookie(&http.Cookie{Name: "__Host-auth_sso", Value: sso})
	response, err = client.Do(get)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusSeeOther || strings.Contains(response.Header.Get("Location"), "username") {
		t.Fatalf("SSO did not issue silently: %d %s", response.StatusCode, response.Header.Get("Location"))
	}
	silentCallback, _ := url.Parse(response.Header.Get("Location"))
	silentCode := silentCallback.Query().Get("code")
	response.Body.Close()
	if silentCode == "" {
		t.Fatal("SSO did not issue an authorization code")
	}
	denialState, _ := randomToken(32)
	denialChallenge, _ := randomToken(32)
	deniedQuery := url.Values{"callback": {login.Callback}, "site": {login.Site}, "state": {denialState}, "challenge": {denialChallenge}, "role": {"unassigned"}, "ttl": {"3600"}}
	deniedLogin, _ := http.NewRequest(http.MethodGet, server.URL+"/login?"+deniedQuery.Encode(), nil)
	deniedLogin.AddCookie(&http.Cookie{Name: "__Host-auth_sso", Value: sso})
	response, err = client.Do(deniedLogin)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusForbidden || response.Header.Get("Location") != "" {
		t.Fatalf("authenticated user without required role got %d and %q", response.StatusCode, response.Header.Get("Location"))
	}
	response.Body.Close()

	api := func(path string, body any, authorized bool) *http.Response {
		t.Helper()
		data, _ := json.Marshal(body)
		request, _ := http.NewRequest(http.MethodPost, server.URL+path, strings.NewReader(string(data)))
		request.Header.Set("Content-Type", "application/json")
		if authorized {
			request.Header.Set("Authorization", "Bearer "+strings.Repeat("k", 32))
		}
		result, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	unauthorized := api("/api/sites", map[string]string{"origin": "https://evil.example"}, false)
	if unauthorized.StatusCode != http.StatusUnauthorized {
		t.Fatalf("untrusted site registration status %d", unauthorized.StatusCode)
	}
	unauthorized.Body.Close()
	unauthorized = api("/api/health", nil, false)
	if unauthorized.StatusCode != http.StatusUnauthorized {
		t.Fatalf("untrusted health API status %d", unauthorized.StatusCode)
	}
	unauthorized.Body.Close()
	badSite := api("/api/sites", map[string]string{"origin": "https://app*.example.com"}, true)
	if badSite.StatusCode != http.StatusBadRequest {
		t.Fatalf("ambiguous wildcard registration status %d", badSite.StatusCode)
	}
	badSite.Body.Close()
	registeredSite := api("/api/sites", map[string]string{"origin": "https://*.home.example.com"}, true)
	if registeredSite.StatusCode != http.StatusNoContent {
		t.Fatalf("wildcard registration status %d", registeredSite.StatusCode)
	}
	registeredSite.Body.Close()

	exchange := map[string]any{"code": silentCode, "verifier": verifier, "callback": login.Callback, "site": login.Site, "state": login.State, "role": login.Role, "ttl_seconds": login.TTL}
	response = api("/api/exchange", exchange, true)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("code exchange status %d", response.StatusCode)
	}
	var issued struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(response.Body).Decode(&issued); err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	response = api("/api/validate", map[string]any{"token": issued.Token, "site": "https://other.example.com", "role": login.Role, "ttl_seconds": 3600}, true)
	var otherSite Validation
	if err := json.NewDecoder(response.Body).Decode(&otherSite); err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if otherSite.Outcome != "forbidden" {
		t.Fatalf("wildcard registration allowed a grant on another origin: %+v", otherSite)
	}
	response = api("/api/exchange", exchange, true)
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed code status %d", response.StatusCode)
	}
	response.Body.Close()
	response = api("/api/validate", map[string]any{"token": "opaque", "site": login.Site, "role": login.Role, "ttl_seconds": 3600}, false)
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("untrusted validation status %d", response.StatusCode)
	}
	response.Body.Close()

	logoutPage, err := client.Get(server.URL + "/logout")
	if err != nil {
		t.Fatal(err)
	}
	logoutCSRF := findCookie(t, logoutPage.Cookies(), "__Host-auth_csrf")
	logoutPage.Body.Close()
	logoutForm := url.Values{"csrf": {logoutCSRF.Value}}
	logout, _ := http.NewRequest(http.MethodPost, server.URL+"/logout", strings.NewReader(logoutForm.Encode()))
	logout.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	logout.AddCookie(logoutCSRF)
	logout.AddCookie(&http.Cookie{Name: "__Host-auth_sso", Value: sso})
	response, err = client.Do(logout)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("signout status %d", response.StatusCode)
	}
	if cleared := findCookie(t, response.Cookies(), "__Host-auth_sso"); cleared.MaxAge >= 0 {
		t.Fatalf("SSO cookie was not cleared: %+v", cleared)
	}
	response.Body.Close()
	response = api("/api/validate", map[string]any{"token": issued.Token, "site": login.Site, "role": login.Role, "ttl_seconds": 3600}, true)
	var revoked Validation
	if err := json.NewDecoder(response.Body).Decode(&revoked); err != nil {
		t.Fatal(err)
	}
	if revoked.Outcome != "invalid" {
		t.Fatalf("signout retained grant: %+v", revoked)
	}
	response.Body.Close()
}

func readBody(t *testing.T, response *http.Response) string {
	t.Helper()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func findCookie(t *testing.T, cookies []*http.Cookie, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie
		}
	}
	t.Fatalf("cookie %q missing", name)
	return nil
}

func TestLoginRejectsUnregisteredAndAmbiguousCallbacks(t *testing.T) {
	store, _ := testStore(t)
	service, err := NewServer(store, strings.Repeat("k", 32))
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	previousOutput := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(previousOutput) })
	state, err := randomToken(32)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, key, value, reason string
	}{
		{"foreign callback", "callback", "https://evil.example/_caddy_auth/callback", "invalid_callback"},
		{"encoded callback", "callback", "https://app.example.com/%5f_caddy_auth/callback", "invalid_callback"},
		{"callback userinfo", "callback", "https://app.example.com@evil.example/_caddy_auth/callback", "invalid_callback"},
		{"callback query", "callback", "https://app.example.com/_caddy_auth/callback?next=private-value", "invalid_callback"},
		{"invalid origin", "site", "http://app.example.com", "invalid_origin"},
		{"invalid state", "state", "private-value", "invalid_state"},
		{"invalid challenge", "challenge", "private-value", "invalid_pkce"},
		{"invalid ttl", "ttl", "0", "invalid_ttl"},
		{"missing parameter", "role", "", "malformed_parameters"},
		{"unregistered site", "site", "https://unregistered.example.com", "unregistered_site"},
	} {
		t.Run(test.name, func(t *testing.T) {
			query := url.Values{"callback": {"https://app.example.com/_caddy_auth/callback"}, "site": {"https://app.example.com"}, "state": {state}, "challenge": {state}, "role": {"accounting"}, "ttl": {"3600"}}
			query.Set(test.key, test.value)
			if test.reason == "unregistered_site" {
				query.Set("callback", test.value+"/_caddy_auth/callback")
			}
			logs.Reset()
			response := httptest.NewRecorder()
			service.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/login?"+query.Encode(), nil))
			if response.Code != http.StatusBadRequest || response.Body.String() != "invalid login request\n" {
				t.Fatalf("rejection response = %d %q", response.Code, response.Body.String())
			}
			if !strings.HasSuffix(logs.String(), "WARN invalid login attempt: reason="+test.reason+"\n") {
				t.Fatalf("rejection diagnostic = %q", logs.String())
			}
			for _, value := range []string{"private-value", state, "https://", "accounting"} {
				if strings.Contains(logs.String(), value) {
					t.Fatalf("rejection diagnostic contains request data: %q", logs.String())
				}
			}
		})
	}
}

func TestLoginRateLimitUsesClientIPBehindLoopbackProxy(t *testing.T) {
	limiter := loginLimiter{counts: make(map[string]rateEntry)}
	request := httptest.NewRequest(http.MethodPost, "https://auth.example.com/login", nil)
	request.RemoteAddr = "127.0.0.1:51000"
	request.Header.Set("X-Forwarded-For", "203.0.113.9, 127.0.0.1")
	if got := clientIP(request); got != "203.0.113.9" {
		t.Fatalf("proxied client IP = %q", got)
	}
	request.RemoteAddr = "198.51.100.2:443"
	request.Header.Set("X-Forwarded-For", "192.0.2.7")
	if got := clientIP(request); got != "198.51.100.2" {
		t.Fatalf("untrusted forwarded IP = %q", got)
	}
	request.RemoteAddr = "127.0.0.1:51000"
	request.Header.Set("X-Forwarded-For", "203.0.113.9, 127.0.0.1")
	for attempt := 1; attempt <= 10; attempt++ {
		if !limiter.allow(clientIP(request)) {
			t.Fatalf("attempt %d was unexpectedly blocked", attempt)
		}
	}
	if limiter.allow(clientIP(request)) {
		t.Fatal("eleventh password attempt was allowed")
	}
	if !limiter.allow("203.0.113.10") {
		t.Fatal("limit for one client blocked another client")
	}
}
