package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// The empty ID always refers to the original URNET_AUTH_STATE. It does not
// follow changes to the main port. Never use a display name as a filename.
type accountProfile struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	UserAuth string `json:"userAuth,omitempty"`
	Password string `json:"password,omitempty"`
}

func (c savedConf) profiles() []accountProfile {
	name := c.DefaultName
	if name == "" {
		name = "默认账号"
	}
	return append([]accountProfile{{ID: "", Name: name, UserAuth: c.UserAuth, Password: c.Password}}, c.Accounts...)
}
func (c savedConf) account(id string) (accountProfile, bool) {
	for _, a := range c.profiles() {
		if a.ID == id && validAccountID(id) {
			return a, true
		}
	}
	return accountProfile{}, false
}
func (c savedConf) accountName(id string) string {
	if a, ok := c.account(id); ok {
		return a.Name
	}
	return "账号不存在"
}
func validAccountID(id string) bool {
	if id == "" {
		return true
	}
	if len(id) != 32 || strings.ToLower(id) != id {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}
func accountPath(id string) string {
	if id == "" {
		return authState
	}
	if !validAccountID(id) {
		return ""
	}
	return filepath.Join(filepath.Dir(confFile), "accounts", id, "auth_state")
}
func writePrivateFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".urnetd-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err == nil {
		return nil
	} else if runtime.GOOS != "windows" {
		return err
	}

	// Windows cannot rename over an existing destination. Move the old file
	// aside only after the new contents are complete, and restore it if the
	// second rename fails. The caller still gets an atomic-looking replacement
	// without deleting the only copy first.
	backup, err := os.CreateTemp(filepath.Dir(path), ".urnetd-backup-*")
	if err != nil {
		return err
	}
	backupName := backup.Name()
	if err := backup.Close(); err != nil {
		_ = os.Remove(backupName)
		return err
	}
	if err := os.Remove(backupName); err != nil {
		return err
	}
	if err := os.Rename(path, backupName); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		_ = os.Rename(backupName, path)
		return err
	}
	_ = os.Remove(backupName)
	return nil
}
func credentialRevision(path string) [32]byte {
	tok, err := readByJwt(path)
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256([]byte(tok))
}
func accountInfo(id string) (*jwtInfo, error) {
	tok, err := readByJwt(accountPath(id))
	if err != nil {
		return nil, err
	}
	return decodeJwt(tok)
}
func usableAccount(c savedConf, id string) error {
	a, ok := c.account(id)
	if !ok {
		return errors.New("账号不存在，请刷新账号列表")
	}
	info, err := accountInfo(id)
	if err != nil || info.Expired {
		return fmt.Errorf("%s 的凭据缺失、无效或已过期，请重新登录", a.Name)
	}
	return nil
}

// Explicit allow-list: no login identifiers, credential paths or token fragments.
type accountView struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Primary   bool     `json:"primary"`
	Remember  bool     `json:"remember"`
	Status    string   `json:"status"`
	Network   string   `json:"network,omitempty"`
	ExpiresAt string   `json:"expiresAt,omitempty"`
	Nodes     []string `json:"nodes"`
}

func accountViews(c savedConf, nodes []subscriptionNode) []accountView {
	var views []accountView
	for _, a := range c.profiles() {
		v := accountView{ID: a.ID, Name: a.Name, Primary: c.PrimaryAccount == a.ID, Remember: a.UserAuth != "" && a.Password != "", Status: "missing", Nodes: []string{}}
		if info, err := accountInfo(a.ID); err == nil {
			v.Status = "valid"
			if info.Expired {
				v.Status = "expired"
			}
			v.Network = info.NetworkName
			v.ExpiresAt = info.ExpiresAt.Format(time.RFC3339)
		} else if !os.IsNotExist(err) {
			v.Status = "invalid"
		}
		for _, n := range nodes {
			if n.AccountID == a.ID {
				v.Nodes = append(v.Nodes, subscriptionNodeLabel(n))
			}
		}
		views = append(views, v)
	}
	return views
}

type accountRequest struct {
	Action   string `json:"action"`
	ID       string `json:"id"`
	Name     string `json:"name"`
	Code     string `json:"code"`
	Token    string `json:"token"`
	UserAuth string `json:"userAuth"`
	Password string `json:"password"`
	Remember bool   `json:"remember"`
}

func (b accountRequest) login() (string, error) {
	switch {
	case b.Code != "":
		return loginWithAuthCode(b.Code)
	case b.UserAuth != "" && b.Password != "":
		tok, _, err := loginWithPassword(b.UserAuth, b.Password)
		return tok, err
	case b.Token != "":
		if tok, ok := extractJwt(b.Token); ok {
			return tok, nil
		}
	}
	return "", errors.New("请输入授权码、完整 JWT 或账号和密码")
}

func checkName(c savedConf, name, id string) error {
	if name == "" || utf8.RuneCountInString(name) > 32 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return errors.New("账号名称需为 1–32 个可显示字符")
	}
	for _, a := range c.profiles() {
		if a.ID != id && strings.EqualFold(a.Name, name) {
			return errors.New("该账号名称已被使用")
		}
	}
	return nil
}

// Hold confMu across validation and commit, never while waiting on a remote login.
// The same lock protects subscription binding changes against concurrent deletion.
func saveProfile(b accountRequest, token string, expected *[32]byte) error {
	if b.Action == "delete" {
		// A retiring worker is already absent from the map, but it may still
		// be reading the credential until stopLocked has completed.
		if !subscriptions.opMu.TryLock() {
			return errors.New("订阅节点正在变更，请稍后再删除账号")
		}
		defer subscriptions.opMu.Unlock()
	}
	confMu.Lock()
	defer confMu.Unlock()
	if err := checkConfFile(); err != nil {
		return err
	}
	c := loadConf()
	a, exists := c.account(b.ID)
	if b.Action == "create" {
		if _, err := os.Stat(accountPath(b.ID)); exists || !validAccountID(b.ID) || !os.IsNotExist(err) {
			return errors.New("账号 ID 冲突")
		}
		a.ID = b.ID
	} else if !exists {
		return errors.New("找不到该账号，请刷新后重试")
	}
	if b.Action == "rename" || b.Action == "create" {
		if err := checkName(c, b.Name, b.ID); err != nil {
			return err
		}
		a.Name = b.Name
	}
	path := accountPath(b.ID)
	if b.Action == "delete" {
		if b.ID == "" {
			return errors.New("默认账号不能删除")
		}
		if c.PrimaryAccount == b.ID {
			return errors.New("请先切换主入口账号")
		}
		if subscriptions.usesAccount(b.ID) {
			return errors.New("该账号仍绑定订阅节点，请先在地区页更换账号并保存，等待切换完成")
		}
		for i, p := range c.Accounts {
			if p.ID == b.ID {
				c.Accounts = append(c.Accounts[:i], c.Accounts[i+1:]...)
				break
			}
		}
		if err := saveConf(c); err != nil {
			return err
		}
		for _, suffix := range []string{".bak", ".tmp", ""} {
			if err := os.Remove(path + suffix); err != nil && !os.IsNotExist(err) {
				return errors.New("账号已移除，凭据文件清理失败，请检查文件权限")
			}
		}
		_ = os.Remove(filepath.Dir(path))
		return nil
	}
	if b.Action == "forget" {
		a.UserAuth, a.Password = "", ""
	}
	if token != "" {
		info, err := decodeJwt(token)
		if err != nil || info.Expired {
			return errors.New("凭据格式无效或已过期，原凭据未更改")
		}
		if expected != nil && (credentialRevision(path) != *expected || a.UserAuth != b.UserAuth || a.Password != b.Password) {
			return errors.New("续期期间账号已变更，忽略旧结果")
		}
		a.UserAuth, a.Password = "", ""
		if b.Remember && b.Code == "" && b.Token == "" {
			a.UserAuth, a.Password = b.UserAuth, b.Password
		}
	}
	if a.ID == "" {
		if b.Action == "rename" {
			c.DefaultName = a.Name
		}
		c.UserAuth, c.Password = a.UserAuth, a.Password
	} else if !exists {
		c.Accounts = append(c.Accounts, a)
	} else {
		for i, p := range c.Accounts {
			if p.ID == a.ID {
				c.Accounts[i] = a
				break
			}
		}
	}
	if token == "" {
		return saveConf(c)
	}
	old, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return errors.New("无法读取原凭据")
	}
	if err := writeByJwt(path, token); err != nil {
		return errors.New("保存凭据失败，请检查文件权限")
	}
	if err := saveConf(c); err != nil {
		var undo error
		if old == nil {
			undo = os.Remove(path)
		} else {
			undo = writePrivateFile(path, old)
		}
		if undo != nil {
			return errors.New("配置写入和凭据回滚失败，请检查数据目录")
		}
		return errors.New("配置写入失败，已撤回凭据修改")
	}
	return nil
}

// Account mutations share a lock so a main-port switch cannot race deletion.
// Credential exchange is deliberately outside the critical section.
var accountOps sync.Mutex

func (s *Server) usePrimary(id string) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if err := usableAccount(loadConf(), id); err != nil {
		return err
	}
	s.mu.Lock()
	prev, running, country := s.accountID, s.running, s.country
	if s.retired {
		s.mu.Unlock()
		return errors.New("服务正在退出")
	}
	if prev == id {
		s.mu.Unlock()
		return nil
	}
	s.busy = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.busy = false; s.mu.Unlock() }()
	if running {
		s.stopLocked()
	}
	setID := func(next string) {
		s.mu.Lock()
		s.accountID = next
		s.exitHistory = nil
		s.exitIP, s.exitCity, s.exitCC = "", "", ""
		s.started = time.Time{}
		s.crashes = 0
		s.latency = 0
		s.exitVerifiedAt = time.Time{}
		s.probeErr = ""
		s.lastErr = ""
		s.mu.Unlock()
	}
	setID(id)
	var err error
	if running {
		err = s.startLocked(country)
	}
	if err == nil {
		err = updateConf(func(c *savedConf) { c.PrimaryAccount = id })
	}
	if err == nil {
		s.invalidateRegions()
		return nil
	}
	if running {
		s.stopLocked()
	}
	setID(prev)
	if running {
		if e := s.startLocked(country); e != nil {
			s.mu.Lock()
			s.lastErr = "主入口切换和回滚均失败，请检查原账号"
			s.mu.Unlock()
			return errors.New("主入口切换和回滚均失败，请检查原账号")
		}
	}
	return errors.New("主入口切换失败，已恢复原账号")
}

func (s *Server) reloadAccount(id string, manual bool) {
	s.opMu.Lock()
	s.mu.Lock()
	same, running, country, rev := s.accountID == id && !s.retired, s.running, s.country, s.credential
	s.mu.Unlock()
	if same {
		s.invalidateRegions()
		if (running || manual) && (!running || rev != credentialRevision(accountPath(id))) {
			if country == "" {
				country = loadCountry()
			}
			s.switchLocked(country)
		}
	}
	s.opMu.Unlock()
	subscriptions.refreshAccount(id)
}
func (s *Server) invalidateRegions() {
	s.rMu.Lock()
	s.regions = nil
	s.regionsAt = time.Time{}
	s.rMu.Unlock()
}

func (s *Server) editAccount(b accountRequest) (map[string]any, error) {
	b.Name = strings.TrimSpace(b.Name)
	b.UserAuth = strings.TrimSpace(b.UserAuth)
	var token string
	result := map[string]any{"ok": true}
	switch b.Action {
	case "create", "update":
		c := loadConf()
		if b.Action == "create" {
			var raw [16]byte
			if _, err := rand.Read(raw[:]); err != nil {
				return nil, err
			}
			b.ID = hex.EncodeToString(raw[:])
			if err := checkName(c, b.Name, b.ID); err != nil {
				return nil, err
			}
		} else if _, ok := c.account(b.ID); !ok {
			return nil, errors.New("账号不存在")
		}
		methods := 0
		if b.Token != "" {
			methods++
		}
		if b.Code != "" {
			methods++
		}
		if b.UserAuth != "" || b.Password != "" {
			methods++
		}
		if methods != 1 {
			return nil, errors.New("请只选择一种登录方式")
		}
		var err error
		token, err = b.login()
		if err != nil || token == "" {
			if b.Code != "" {
				return nil, errors.New("授权码登录失败，请使用一分钟内生成且未用过的授权码")
			}
			if b.Token != "" {
				return nil, errors.New("没有识别到有效 JWT")
			}
			return nil, errors.New("账号登录失败，请检查账号和密码；需要验证码或第三方登录时请改用授权码")
		}
		info, err := decodeJwt(token)
		if err != nil || info.Expired {
			return nil, errors.New("凭据格式无效或已过期，原凭据未更改")
		}
		result["network"], result["expiresAt"], result["daysLeft"] = info.NetworkName, info.ExpiresAt.Format("2006-01-02 15:04"), info.DaysLeft
		result["expired"], result["remember"] = false, b.Remember && b.Password != ""
	case "rename", "delete", "primary", "forget":
	default:
		return nil, errors.New("未知账号操作")
	}
	accountOps.Lock()
	defer accountOps.Unlock()
	if b.Action == "primary" {
		return result, s.usePrimary(b.ID)
	}
	if err := saveProfile(b, token, nil); err != nil {
		return nil, err
	}
	result["id"] = b.ID
	if b.Action == "update" {
		result["restarting"] = true
		go s.reloadAccount(b.ID, true)
	}
	return result, nil
}

func (s *Server) handleAccounts(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet && r.URL.Path == "/api/accounts" {
		json.NewEncoder(w).Encode(map[string]any{"accounts": accountViews(loadConf(), subscriptions.snapshot())})
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(405)
		return
	}
	var b accountRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&b); err != nil {
		writeProbeError(w, 400, "请求格式不正确")
		return
	}
	if r.URL.Path != "/api/accounts" {
		if b.ID != "" {
			writeProbeError(w, 400, "请使用账号管理接口操作其他账号")
			return
		}
		// Existing clients only update the legacy profile.
		b.ID = ""
		b.Action = "update"
	} else if b.Action != "create" && b.ID == "" && r.URL.Query().Get("default") != "1" {
		writeProbeError(w, 400, "请明确选择要操作的账号")
		return
	}
	result, err := s.editAccount(b)
	if err != nil {
		writeProbeError(w, 400, err.Error())
		return
	}
	json.NewEncoder(w).Encode(result)
}

func (s *Server) watchAccounts() {
	// Compare credential contents, not mtimes. Rewriting metadata alone should
	// never drop active connections or cause a second restart after a panel edit.
	last := map[string][32]byte{}
	scan := func(initial bool) {
		current := map[string][32]byte{}
		c := loadConf()
		for _, a := range c.profiles() {
			rev := credentialRevision(accountPath(a.ID))
			current[a.ID] = rev
			if old, ok := last[a.ID]; !initial && ok && old != rev && rev != ([32]byte{}) && usableAccount(c, a.ID) == nil {
				go s.reloadAccount(a.ID, false)
			}
		}
		last = current
	}
	scan(true)
	for range time.Tick(30 * time.Second) {
		scan(false)
	}
}
func (s *Server) renewAccounts() {
	for range time.Tick(6 * time.Hour) {
		for _, a := range loadConf().profiles() {
			if a.UserAuth == "" || a.Password == "" {
				continue
			}
			path := accountPath(a.ID)
			rev := credentialRevision(path)
			if jwtDaysLeft(path) > 5 {
				continue
			}
			b := accountRequest{Action: "update", ID: a.ID, UserAuth: a.UserAuth, Password: a.Password, Remember: true}
			tok, err := b.login()
			if err != nil || tok == "" {
				s.note("[urnetd] " + a.Name + " 自动续期失败，请到账号页更新凭据")
				continue
			}
			accountOps.Lock()
			err = saveProfile(b, tok, &rev)
			accountOps.Unlock()
			if err != nil {
				s.note("[urnetd] " + a.Name + " 未保存续期结果，请检查账号状态")
				continue
			}
			s.reloadAccount(a.ID, false)
		}
	}
}
