package utils

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/sessions"

	"github.com/reef-pi/reef-pi/controller/storage"
)

const (
	authSessionName = "auth"
	authStateKey    = "auth_state"
)

type Auth interface {
	SignIn(http.ResponseWriter, *http.Request)
	SignOut(http.ResponseWriter, *http.Request)
	IssueToken(http.ResponseWriter, *http.Request)
	UpdateCredentials(http.ResponseWriter, *http.Request)
	Me(http.ResponseWriter, *http.Request)
	Authenticate(http.HandlerFunc) http.HandlerFunc
}

type authState struct {
	SessionSecret string `json:"session_secret"`
	TokenSecret   string `json:"token_secret"`
}

type tokenHeader struct {
	Algorithm string `json:"alg"`
	Type      string `json:"typ"`
}

type tokenClaims struct {
	Subject  string `json:"sub"`
	IssuedAt int64  `json:"iat"`
}

//swagger:model tokenResponse
type TokenResponse struct {
	Token     string `json:"token"`
	TokenType string `json:"token_type"`
}

type auth struct {
	credentialsManager *CredentialsManager
	store              storage.Store
	bucket             string

	mu        sync.RWMutex
	authState authState
	cookiejar *sessions.CookieStore
}

func NewAuth(b string, store storage.Store) (Auth, error) {
	a := &auth{
		credentialsManager: NewCredentialsManager(store, b),
		store:              store,
		bucket:             b,
	}

	_, err := a.getCredentials()
	if err != nil {
		log.Println("ERROR: Failed to load credentials. Error", err)
		log.Println("WARNING: Setting default credentials")
		if err := a.defaultCredentials(); err != nil {
			log.Println("ERROR: Failed to set default credentials. Error", err)
			return nil, err
		}
	}

	if err := a.initializeAuthState(); err != nil {
		return nil, err
	}

	return a, nil
}

func (a *auth) Authenticate(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		log.Printf("API Request:'%6s %s' from: %s\n", req.Method, req.URL.String(), req.RemoteAddr)
		if req.Header.Get("Authorization") != "" {
			if _, err := a.authenticateBearer(req); err != nil {
				log.Println("unauthorized bearer request.", req.RemoteAddr, "error:", err)
				http.Error(w, "Unauthorized.", http.StatusUnauthorized)
				return
			}
			fn(w, req)
			return
		}

		if err := a.authenticateSession(w, req); err != nil {
			log.Println("unauthorized session request.", req.RemoteAddr, "error:", err)
			http.Error(w, "Unauthorized.", http.StatusUnauthorized)
			return
		}
		fn(w, req)
	}
}

func (a *auth) Me(w http.ResponseWriter, req *http.Request) {
	JSONResponse("you?", w, req)
}

func (a *auth) SignIn(w http.ResponseWriter, req *http.Request) {
	reqCredentials, ok := a.decodeCredentials(w, req)
	if !ok {
		return
	}

	session, _ := a.getCookieStore().Get(req, authSessionName)
	if session.Values["user"] == reqCredentials.User {
		log.Println("Already logged in.", req.RemoteAddr)
		a.writeJSONResponse(http.StatusOK, nil, w)
		return
	}

	if err := a.validateCredentials(reqCredentials); err != nil {
		if err == errInvalidCredentials {
			log.Println("DEBUG:", "Access Denied for", req.RemoteAddr)
			a.writeJSONResponse(http.StatusUnauthorized, nil, w)
			return
		}
		log.Println("ERROR: Not able to fetch authentication creds. Error:", err)
		a.writeJSONResponse(http.StatusInternalServerError, nil, w)
		return
	}

	log.Println("Access granted for:", req.RemoteAddr)
	session.Values["user"] = reqCredentials.User
	if err := session.Save(req, w); err != nil {
		log.Println("ERROR: Failed to save auth session. Error:", err)
		a.writeJSONResponse(http.StatusInternalServerError, nil, w)
		return
	}
	a.writeJSONResponse(http.StatusOK, nil, w)
}

func (a *auth) SignOut(w http.ResponseWriter, req *http.Request) {
	session, _ := a.getCookieStore().Get(req, authSessionName)
	defer session.Save(req, w)
	session.Options.MaxAge = -1
	log.Println("Sign out:", req.RemoteAddr)
}

func (a *auth) IssueToken(w http.ResponseWriter, req *http.Request) {
	reqCredentials, ok := a.decodeCredentials(w, req)
	if !ok {
		return
	}

	if err := a.validateCredentials(reqCredentials); err != nil {
		if err == errInvalidCredentials {
			a.writeJSONResponse(http.StatusUnauthorized, nil, w)
			return
		}
		log.Println("ERROR: Not able to issue auth token. Error:", err)
		a.writeJSONResponse(http.StatusInternalServerError, nil, w)
		return
	}

	token, err := a.generateToken(reqCredentials.User)
	if err != nil {
		log.Println("ERROR: Failed to generate auth token. Error:", err)
		a.writeJSONResponse(http.StatusInternalServerError, nil, w)
		return
	}
	a.writeJSONResponse(http.StatusOK, TokenResponse{
		Token:     token,
		TokenType: "Bearer",
	}, w)
}

func (a *auth) getCredentials() (Credentials, error) {
	return a.credentialsManager.Get()
}

func (a *auth) UpdateCredentials(w http.ResponseWriter, req *http.Request) {
	var credentials Credentials
	if req.Body == nil {
		http.Error(w, "No body request", http.StatusBadRequest)
		return
	}
	defer req.Body.Close()
	if err := json.NewDecoder(req.Body).Decode(&credentials); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := a.credentialsManager.Update(credentials); err != nil {
		ErrorResponse(http.StatusInternalServerError, "Failed to update credentials. Error: "+err.Error(), w)
		return
	}
	if err := a.rotateAuthState(); err != nil {
		ErrorResponse(http.StatusInternalServerError, "Failed to rotate auth secrets. Error: "+err.Error(), w)
		return
	}
	if err := a.clearSession(req, w); err != nil {
		log.Println("ERROR: Failed to clear auth session after rotating credentials. Error:", err)
	}
}

func (a *auth) defaultCredentials() error {
	return a.credentialsManager.Update(Credentials{
		User:     "reef-pi",
		Password: "reef-pi",
	})
}

var errInvalidCredentials = fmt.Errorf("invalid credentials")

func (a *auth) authenticateSession(w http.ResponseWriter, req *http.Request) error {
	authSession, err := a.getCookieStore().Get(req, authSessionName)
	if err != nil {
		return err
	}
	user, ok := authSession.Values["user"].(string)
	if !ok || user == "" {
		return fmt.Errorf("user is not set")
	}
	return authSession.Save(req, w)
}

func (a *auth) authenticateBearer(req *http.Request) (string, error) {
	token, err := parseBearerToken(req.Header.Get("Authorization"))
	if err != nil {
		return "", err
	}
	return a.validateToken(token)
}

func (a *auth) validateCredentials(credentials Credentials) error {
	validCredentials, err := a.credentialsManager.Validate(credentials)
	if err != nil {
		return err
	}
	if !validCredentials {
		return errInvalidCredentials
	}
	return nil
}

func (a *auth) initializeAuthState() error {
	state, err := a.loadAuthState()
	if err != nil {
		return err
	}
	a.setAuthState(state)
	return nil
}

func (a *auth) loadAuthState() (authState, error) {
	rawState, err := a.store.RawGet(a.bucket, authStateKey)
	if err != nil {
		return authState{}, err
	}

	var state authState
	if len(rawState) != 0 {
		if err := json.Unmarshal(rawState, &state); err != nil {
			return authState{}, err
		}
	}

	updated := false
	if state.SessionSecret == "" {
		state.SessionSecret, err = generateAuthSecret()
		if err != nil {
			return authState{}, err
		}
		updated = true
	}
	if state.TokenSecret == "" {
		state.TokenSecret, err = generateAuthSecret()
		if err != nil {
			return authState{}, err
		}
		updated = true
	}
	if updated {
		if err := a.store.Update(a.bucket, authStateKey, state); err != nil {
			return authState{}, err
		}
	}
	return state, nil
}

func (a *auth) rotateAuthState() error {
	sessionSecret, err := generateAuthSecret()
	if err != nil {
		return err
	}
	tokenSecret, err := generateAuthSecret()
	if err != nil {
		return err
	}
	state := authState{
		SessionSecret: sessionSecret,
		TokenSecret:   tokenSecret,
	}
	if err := a.store.Update(a.bucket, authStateKey, state); err != nil {
		return err
	}
	a.setAuthState(state)
	return nil
}

func (a *auth) setAuthState(state authState) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.authState = state
	a.cookiejar = newCookieStore(state.SessionSecret)
}

func (a *auth) getCookieStore() *sessions.CookieStore {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.cookiejar
}

func (a *auth) getTokenSecret() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.authState.TokenSecret
}

func (a *auth) generateToken(user string) (string, error) {
	header, err := encodeTokenPart(tokenHeader{
		Algorithm: "HS256",
		Type:      "JWT",
	})
	if err != nil {
		return "", err
	}
	claims, err := encodeTokenPart(tokenClaims{
		Subject:  user,
		IssuedAt: time.Now().Unix(),
	})
	if err != nil {
		return "", err
	}
	signingInput := header + "." + claims
	signature, err := a.signToken(signingInput)
	if err != nil {
		return "", err
	}
	return signingInput + "." + signature, nil
}

func (a *auth) validateToken(token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("malformed token")
	}

	var header tokenHeader
	if err := decodeTokenPart(parts[0], &header); err != nil {
		return "", err
	}
	if header.Algorithm != "HS256" || header.Type != "JWT" {
		return "", fmt.Errorf("unsupported token format")
	}

	signingInput := parts[0] + "." + parts[1]
	expectedSignature, err := a.signToken(signingInput)
	if err != nil {
		return "", err
	}
	if !hmac.Equal([]byte(parts[2]), []byte(expectedSignature)) {
		return "", fmt.Errorf("invalid token signature")
	}

	var claims tokenClaims
	if err := decodeTokenPart(parts[1], &claims); err != nil {
		return "", err
	}
	if claims.Subject == "" {
		return "", fmt.Errorf("missing token subject")
	}

	credentials, err := a.getCredentials()
	if err != nil {
		return "", err
	}
	if credentials.User != claims.Subject {
		return "", fmt.Errorf("token subject mismatch")
	}
	return claims.Subject, nil
}

func (a *auth) signToken(signingInput string) (string, error) {
	mac := hmac.New(sha256.New, []byte(a.getTokenSecret()))
	if _, err := mac.Write([]byte(signingInput)); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func (a *auth) decodeCredentials(w http.ResponseWriter, req *http.Request) (Credentials, bool) {
	var reqCredentials Credentials
	if req.Body == nil {
		http.Error(w, "No body request", http.StatusBadRequest)
		return reqCredentials, false
	}
	defer req.Body.Close()
	if err := json.NewDecoder(req.Body).Decode(&reqCredentials); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return reqCredentials, false
	}
	return reqCredentials, true
}

func (a *auth) clearSession(req *http.Request, w http.ResponseWriter) error {
	session, _ := a.getCookieStore().Get(req, authSessionName)
	session.Options.MaxAge = -1
	return session.Save(req, w)
}

func (a *auth) writeJSONResponse(status int, payload interface{}, w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		log.Println("ERROR: Failed to encode json response. Error:", err)
	}
}

func newCookieStore(secret string) *sessions.CookieStore {
	cookieStore := sessions.NewCookieStore([]byte(secret))
	cookieStore.Options.SameSite = http.SameSiteDefaultMode
	cookieStore.Options.Secure = false
	return cookieStore
}

func generateAuthSecret() (string, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(key), nil
}

func encodeTokenPart(payload interface{}) (string, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}

func decodeTokenPart(part string, payload interface{}) error {
	data, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, payload)
}

func parseBearerToken(authorization string) (string, error) {
	fields := strings.Fields(authorization)
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") {
		return "", fmt.Errorf("invalid authorization header")
	}
	if fields[1] == "" {
		return "", fmt.Errorf("empty bearer token")
	}
	return fields[1], nil
}
