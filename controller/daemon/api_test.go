package daemon

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/gorilla/mux"

	"github.com/reef-pi/reef-pi/controller/settings"
	"github.com/reef-pi/reef-pi/controller/storage"
	"github.com/reef-pi/reef-pi/controller/telemetry"
	"github.com/reef-pi/reef-pi/controller/utils"
)

func TestAPI(t *testing.T) {
	r := newTestReefPi(t, "api-test.db")
	defer func() {
		if err := r.Stop(); err != nil {
			t.Error(err)
		}
	}()

	http.DefaultServeMux = http.NewServeMux()
	tr := utils.NewTestRouter()

	r.UnAuthenticatedAPI(tr.Router)
	r.AuthenticatedAPI(tr.Router)
	r.h.Check()
	if err := tr.Do("GET", "/api/health_stats", new(bytes.Buffer), nil); err != nil {
		t.Error("Failed to get per minute health data.Error:", err)
	}
	body := new(bytes.Buffer)
	if err := json.NewEncoder(body).Encode(utils.Credentials{
		User:     "reef-pi",
		Password: "reef-pi",
	}); err != nil {
		t.Fatal(err)
	}
	if err := tr.Do("POST", "/api/credentials", body, nil); err != nil {
		t.Error("Failed to update creds via api")
	}
	if err := tr.Do("GET", "/api/settings", new(bytes.Buffer), nil); err != nil {
		t.Error("Failed to get settings via api")
	}
	body.Reset()
	if err := json.NewEncoder(body).Encode(&settings.DefaultSettings); err != nil {
		t.Fatal(err)
	}
	if err := tr.Do("POST", "/api/settings", body, nil); err != nil {
		t.Error("Failed to update settings via api")
	}
	if err := tr.Do("GET", "/api/settings", new(bytes.Buffer), nil); err != nil {
		t.Error("Failed to get settings via api")
	}
	body.Reset()
	if err := json.NewEncoder(body).Encode(&telemetry.DefaultTelemetryConfig); err != nil {
		t.Fatal(err)
	}
	if err := tr.Do("POST", "/api/telemetry", body, nil); err != nil {
		t.Error("Failed to update telemetry via api")
	}
	if err := tr.Do("GET", "/api/telemetry", new(bytes.Buffer), nil); err != nil {
		t.Fatal("Failed to get telemetry via api")
	}
	body.Reset()
	if err := json.NewEncoder(body).Encode(&DefaultDashboard); err != nil {
		t.Fatal(err)
	}
	if err := tr.Do("POST", "/api/dashboard", body, nil); err != nil {
		t.Error("Failed to update dashboard via api")
	}
	if err := tr.Do("GET", "/api/dashboard", new(bytes.Buffer), nil); err != nil {
		t.Error("Failed to get dashboard via api")
	}
	if err := r.LogError("test-error", "test message"); err != nil {
		t.Error(err)
	}
	if err := r.LogError("test-error-2", "test message"); err != nil {
		t.Error(err)
	}
	if err := tr.Do("GET", "/api/errors/test-error", new(bytes.Buffer), nil); err != nil {
		t.Error("Failed to list errors using api. Error:", err)
	}
	if err := tr.Do("DELETE", "/api/errors/test-error", new(bytes.Buffer), nil); err != nil {
		t.Error("Failed to delete individual error using api. Error:", err)
	}
	if err := tr.Do("GET", "/api/errors", new(bytes.Buffer), nil); err != nil {
		t.Error("Failed to list errors using api. Error:", err)
	}
	if err := tr.Do("DELETE", "/api/errors/clear", new(bytes.Buffer), nil); err != nil {
		t.Error("Failed to clear errors using api. Error:", err)
	}
	if err := tr.Do("POST", "/api/telemetry/test_message", new(bytes.Buffer), nil); err != nil {
		t.Error("Failed to send test message using api. Error:", err)
	}
}

func TestAPIBearerAuth(t *testing.T) {
	r := newTestReefPi(t, "api-auth-test.db")
	defer func() {
		if err := r.Stop(); err != nil {
			t.Error(err)
		}
	}()

	handler := newAuthenticatedAPIHandler(t, r)
	creds := utils.Credentials{
		User:     "reef-pi",
		Password: "reef-pi",
	}

	signInResp := doAPIRequest(t, handler, http.MethodPost, "/auth/signin", creds, nil, nil)
	if signInResp.Code != http.StatusOK {
		t.Fatalf("expected sign in to succeed, got %d: %s", signInResp.Code, signInResp.Body.String())
	}
	cookies := signInResp.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected sign in to set auth cookie")
	}

	tokenResp := doAPIRequest(t, handler, http.MethodPost, "/auth/token", creds, nil, nil)
	if tokenResp.Code != http.StatusOK {
		t.Fatalf("expected token issuance to succeed, got %d: %s", tokenResp.Code, tokenResp.Body.String())
	}
	var tokenBody utils.TokenResponse
	if err := json.Unmarshal(tokenResp.Body.Bytes(), &tokenBody); err != nil {
		t.Fatal(err)
	}
	if tokenBody.Token == "" {
		t.Fatal("expected bearer token response")
	}

	cookieAccess := doAPIRequest(t, handler, http.MethodGet, "/api/settings", nil, nil, cookies)
	if cookieAccess.Code != http.StatusOK {
		t.Fatalf("expected cookie-authenticated request to succeed, got %d: %s", cookieAccess.Code, cookieAccess.Body.String())
	}

	bearerAccess := doAPIRequest(t, handler, http.MethodGet, "/api/settings", nil, map[string]string{
		"Authorization": "Bearer " + tokenBody.Token,
	}, nil)
	if bearerAccess.Code != http.StatusOK {
		t.Fatalf("expected bearer-authenticated request to succeed, got %d: %s", bearerAccess.Code, bearerAccess.Body.String())
	}

	invalidBearer := doAPIRequest(t, handler, http.MethodGet, "/api/settings", nil, map[string]string{
		"Authorization": "Bearer definitely-invalid",
	}, cookies)
	if invalidBearer.Code != http.StatusUnauthorized {
		t.Fatalf("expected invalid bearer token to return 401, got %d: %s", invalidBearer.Code, invalidBearer.Body.String())
	}

	updateResp := doAPIRequest(t, handler, http.MethodPost, "/api/credentials", utils.Credentials{
		User:     "reef-pi",
		Password: "updated-password",
	}, nil, cookies)
	if updateResp.Code != http.StatusOK {
		t.Fatalf("expected credential update to succeed, got %d: %s", updateResp.Code, updateResp.Body.String())
	}

	oldCookieResp := doAPIRequest(t, handler, http.MethodGet, "/api/settings", nil, nil, cookies)
	if oldCookieResp.Code != http.StatusUnauthorized {
		t.Fatalf("expected old session cookie to be revoked, got %d: %s", oldCookieResp.Code, oldCookieResp.Body.String())
	}

	oldTokenResp := doAPIRequest(t, handler, http.MethodGet, "/api/settings", nil, map[string]string{
		"Authorization": "Bearer " + tokenBody.Token,
	}, nil)
	if oldTokenResp.Code != http.StatusUnauthorized {
		t.Fatalf("expected old bearer token to be revoked, got %d: %s", oldTokenResp.Code, oldTokenResp.Body.String())
	}

	newTokenResp := doAPIRequest(t, handler, http.MethodPost, "/auth/token", utils.Credentials{
		User:     "reef-pi",
		Password: "updated-password",
	}, nil, nil)
	if newTokenResp.Code != http.StatusOK {
		t.Fatalf("expected new credentials to issue token, got %d: %s", newTokenResp.Code, newTokenResp.Body.String())
	}
}

func newTestReefPi(t *testing.T, dbName string) *ReefPi {
	t.Helper()

	database := filepath.Join(t.TempDir(), dbName)
	store, err := storage.NewStore(database)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := initializeSettings(store); err != nil {
		t.Fatal(err)
	}
	s := settings.DefaultSettings
	s.Capabilities.DevMode = true
	if err := store.Update(Bucket, "settings", s); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	r, err := New("0.1", database)
	if err != nil {
		t.Fatal("Failed to create new reef-pi controller. Error:", err)
	}
	r.settings.Capabilities.DevMode = true
	if err := r.Start(); err != nil {
		t.Fatal("Failed to load subsystem. Error:", err)
	}
	return r
}

func newAuthenticatedAPIHandler(t *testing.T, r *ReefPi) http.Handler {
	t.Helper()

	http.DefaultServeMux = http.NewServeMux()
	router := mux.NewRouter()
	r.UnAuthenticatedAPI(router)
	r.AuthenticatedAPI(router)

	root := http.NewServeMux()
	root.Handle("/auth/", router)
	root.Handle("/api/", r.a.Authenticate(router.ServeHTTP))
	return root
}

func doAPIRequest(t *testing.T, handler http.Handler, method, path string, payload interface{}, headers map[string]string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()

	body := new(bytes.Buffer)
	if payload != nil {
		if err := json.NewEncoder(body).Encode(payload); err != nil {
			t.Fatal(err)
		}
	}

	req := httptest.NewRequest(method, path, body)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	return rr
}
