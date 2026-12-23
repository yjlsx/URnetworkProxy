package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fakeJWT(name string) string {
	raw, _ := json.Marshal(map[string]any{"network_name": name, "exp": time.Now().Add(48 * time.Hour).Unix()})
	return "test." + base64.RawURLEncoding.EncodeToString(raw) + ".fake"
}

func TestPrivateFileRewrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	if err := writePrivateFile(path, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateFile(path, []byte("second")); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "second" {
		t.Fatalf("rewritten file = %q, err = %v", b, err)
	}
}

func setupProfiles(t *testing.T) *Server {
	t.Helper()
	testSubscriptionConfig(t)
	orig, oldAuth, oldBin := subscriptions, authState, binPath
	subscriptions = &subscriptionManager{workers: map[string]*Server{}}
	authState = filepath.Join(filepath.Dir(confFile), "legacy_state")
	binPath, _ = os.Executable()
	s := NewServer()
	t.Cleanup(func() {
		subscriptions.stopAll()
		retireWorker(s)
		subscriptions, authState, binPath = orig, oldAuth, oldBin
	})
	t.Setenv("URNET_TEST_WORKER", "1")
	t.Setenv("URNET_TEST_REPORT_PROFILE", "1")
	t.Setenv("URNET_BIND_HOST", "127.0.0.1")
	if err := writeByJwt(authState, fakeJWT("original")); err != nil {
		t.Fatal(err)
	}
	return s
}
func addProfile(t *testing.T, s *Server, name string) string {
	t.Helper()
	r, err := s.editAccount(accountRequest{Action: "create", Name: name, Token: fakeJWT(name)})
	if err != nil {
		t.Fatal(err)
	}
	return r["id"].(string)
}
func TestAccountPrivacyAndLifecycle(t *testing.T) {
	s := setupProfiles(t)
	before, _ := readByJwt(authState)
	link := subToken()
	next := fakeJWT("other")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"network": map[string]string{"by_jwt": next}})
	}))
	defer upstream.Close()
	t.Setenv("URNET_API_URL", upstream.URL)
	b := accountRequest{Action: "create", Name: "备用", UserAuth: "mock@example.invalid", Password: "fake-secret", Remember: true}
	res, err := s.editAccount(b)
	if err != nil {
		t.Fatal(err)
	}
	id := res["id"].(string)
	if !validAccountID(id) || id == "" {
		t.Fatal("bad ID")
	}
	if tok, _ := readByJwt(accountPath(id)); tok != next {
		t.Fatal("wrong credential file")
	}
	rev := credentialRevision(accountPath(id))
	for _, route := range []string{"/api/accounts", "/api/subscriptions"} {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest("GET", route, nil)
		if route == "/api/accounts" {
			s.handleAccounts(rr, req)
		} else {
			s.handleSubscriptions(rr, req)
		}
		for _, secret := range []string{next, b.Password, b.UserAuth, before} {
			if strings.Contains(rr.Body.String(), secret) {
				t.Fatal("API leaked account secrets")
			}
		}
	}
	if _, err = s.editAccount(accountRequest{ID: id, Action: "forget"}); err != nil {
		t.Fatal(err)
	}
	b.Action, b.ID = "update", id
	if err := saveProfile(b, fakeJWT("stale"), &rev); err == nil {
		t.Fatal("late renewal was allowed to restore cleared credentials")
	}
	if _, err = s.editAccount(accountRequest{Action: "update", ID: id, Token: "bad"}); err == nil {
		t.Fatal("accepted malformed token")
	}
	if credentialRevision(accountPath(id)) != rev {
		t.Fatal("bad update replaced credential")
	}
	if _, err = s.editAccount(accountRequest{Action: "rename", ID: id, Name: "备用2"}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.editAccount(accountRequest{Action: "primary", ID: id}); err != nil {
		t.Fatal(err)
	}
	if loadConf().PrimaryAccount != id || loadConf().accountName(id) != "备用2" {
		t.Fatal("primary/name not persisted")
	}
	del := accountRequest{Action: "delete", ID: id}
	if _, err = s.editAccount(del); err == nil {
		t.Fatal("deleted primary")
	}
	if _, err = s.editAccount(accountRequest{Action: "primary"}); err != nil {
		t.Fatal(err)
	}
	countries := []string{"Japan", "Japan"}
	if err := subscriptions.configureAccounts(countries, map[string][]string{"Japan": {"", id}}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.editAccount(del); err == nil {
		t.Fatal("deleted bound account")
	}
	if err := subscriptions.configure(countries); err != nil {
		t.Fatal(err)
	}
	if err := subscriptions.configureAccounts(countries, map[string][]string{"Japan": {"", "../bad"}}); err == nil {
		t.Fatal("invalid ID accepted")
	}
	reloaded := &subscriptionManager{}
	if err := reloaded.load(); err != nil || reloaded.snapshot()[1].AccountID != id {
		t.Fatal("old client or bad request lost saved binding")
	}
	if err := subscriptions.configure(nil); err != nil {
		t.Fatal(err)
	}
	if _, err = s.editAccount(del); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(accountPath(id)); !os.IsNotExist(err) {
		t.Fatal("credential left on disk")
	}
	if now, _ := readByJwt(authState); now != before || subToken() != link {
		t.Fatal("legacy state or link changed")
	}
}

func freeTestPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}
func expectWorker(t *testing.T, port int, want string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 200)
	n, _ := c.Read(buf)
	if strings.TrimSpace(string(buf[:n])) != want {
		t.Fatalf("port %d: got %q, want %q", port, buf[:n], want)
	}
}
func TestSeparateWorkerAccountsAndRollback(t *testing.T) {
	s := setupProfiles(t)
	id := addProfile(t, s, "second")
	bad := addProfile(t, s, "reject")
	s.port = freeTestPort(t)
	if err := s.startLocked("Germany"); err != nil {
		t.Fatal(err)
	}
	if err := s.usePrimary(bad); err == nil || loadConf().PrimaryAccount != "" {
		t.Fatal("failed startup permanently selected bad account")
	}
	expectWorker(t, s.port, "Germany/original")
	p1, p2 := freeTestPort(t), freeTestPort(t)
	for p1 == p2 {
		p2 = freeTestPort(t)
	}
	subscriptions.nodes = []subscriptionNode{{Country: "Japan", Port: p1}, {Country: "Japan", Slot: 2, Port: p2, AccountID: id}}
	subscriptions.reconcile()
	expectWorker(t, p1, "Japan/original")
	expectWorker(t, p2, "Japan/second")
	first := subscriptions.workers["Japan"]
	pid := first.pid
	if err := writeByJwt(accountPath(id), fakeJWT("new")); err != nil {
		t.Fatal(err)
	}
	s.reloadAccount(id, false)
	expectWorker(t, p1, "Japan/original")
	expectWorker(t, p2, "Japan/new")
	if err := subscriptions.configureAccounts([]string{"Japan", "Japan"}, map[string][]string{"Japan": {"", ""}}); err != nil {
		t.Fatal(err)
	}
	subscriptions.reconcile()
	expectWorker(t, p2, "Japan/original")
	if subscriptions.workers["Japan"] != first || first.pid != pid {
		t.Fatal("unrelated worker restarted")
	}
	expectWorker(t, s.port, "Germany/original")
}

func TestAccountProtectionOnDamagedFiles(t *testing.T) {
	s := setupProfiles(t)
	id := addProfile(t, s, "backup")
	if err := os.WriteFile(subscriptionFile(), []byte("["), 0600); err != nil {
		t.Fatal(err)
	}
	if subscriptions.load() == nil || subscriptions.configure(nil) == nil {
		t.Fatal("damaged subscriptions overwritten")
	}
	if _, err := s.editAccount(accountRequest{ID: id, Action: "delete"}); err == nil {
		t.Fatal("unable to determine bindings, deletion must be blocked")
	}
	if err := os.WriteFile(confFile, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	saveCountry("Japan")
	if _, err := s.editAccount(accountRequest{Action: "rename", Name: "changed"}); err == nil {
		t.Fatal("accepted edit on invalid config")
	}
	if raw, err := os.ReadFile(confFile); err != nil || string(raw) != "{" {
		t.Fatal("damaged configuration overwritten")
	}
}
