package utils

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/reef-pi/reef-pi/controller/storage"
)

func TestAuthIssueToken(t *testing.T) {
	store, err := storage.NewStore(filepath.Join(t.TempDir(), "auth-test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	creds := Credentials{
		User:     "reef-pi",
		Password: "reef-pi",
	}
	if err := store.CreateBucket("reef-pi"); err != nil {
		t.Fatal(err)
	}
	if err := store.Update("reef-pi", "credentials", creds); err != nil {
		t.Fatal(err)
	}

	authenticator, err := NewAuth("reef-pi", store)
	if err != nil {
		t.Fatal(err)
	}
	a := authenticator.(*auth)

	rr := doJSONRequest(t, http.MethodPost, "/auth/token", creds, a.IssueToken)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected token request to succeed, got %d: %s", rr.Code, rr.Body.String())
	}

	var resp TokenResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Token == "" {
		t.Fatal("expected bearer token in response")
	}
	if resp.TokenType != "Bearer" {
		t.Fatalf("expected bearer token type, got %q", resp.TokenType)
	}
	if subject, err := a.validateToken(resp.Token); err != nil {
		t.Fatalf("expected issued token to validate, got error: %v", err)
	} else if subject != creds.User {
		t.Fatalf("expected token subject %q, got %q", creds.User, subject)
	}

	rr = doJSONRequest(t, http.MethodPost, "/auth/token", Credentials{
		User:     "reef-pi",
		Password: "wrong-password",
	}, a.IssueToken)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected invalid credentials to return 401, got %d: %s", rr.Code, rr.Body.String())
	}
}

func TestAuthCredentialUpdateRevokesToken(t *testing.T) {
	store, err := storage.NewStore(filepath.Join(t.TempDir(), "auth-rotate-test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	creds := Credentials{
		User:     "reef-pi",
		Password: "reef-pi",
	}
	if err := store.CreateBucket("reef-pi"); err != nil {
		t.Fatal(err)
	}
	if err := store.Update("reef-pi", "credentials", creds); err != nil {
		t.Fatal(err)
	}

	authenticator, err := NewAuth("reef-pi", store)
	if err != nil {
		t.Fatal(err)
	}
	a := authenticator.(*auth)

	tokenResp := doJSONRequest(t, http.MethodPost, "/auth/token", creds, a.IssueToken)
	if tokenResp.Code != http.StatusOK {
		t.Fatalf("expected token request to succeed, got %d: %s", tokenResp.Code, tokenResp.Body.String())
	}

	var issued TokenResponse
	if err := json.Unmarshal(tokenResp.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}

	updateResp := doJSONRequest(t, http.MethodPost, "/api/credentials", Credentials{
		User:     "reef-pi",
		Password: "updated-password",
	}, a.UpdateCredentials)
	if updateResp.Code != http.StatusOK {
		t.Fatalf("expected credential update to succeed, got %d: %s", updateResp.Code, updateResp.Body.String())
	}

	if _, err := a.validateToken(issued.Token); err == nil {
		t.Fatal("expected previously issued token to be revoked after credential update")
	}
}

func doJSONRequest(t *testing.T, method, path string, payload interface{}, handler http.HandlerFunc) *httptest.ResponseRecorder {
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
	rr := httptest.NewRecorder()
	handler(rr, req)
	return rr
}
