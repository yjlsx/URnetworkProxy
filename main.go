// urnetd — URnetwork 出口管理器（P0）
//
// 一个二进制 = HTTP API + 内嵌前端，只监听 127.0.0.1。
// 它不管代理协议本身，只做四件事：
//  1. 监管 socksproxy 子进程（每个订阅节点一个进程、一个独立端口）
//  2. 切换地区（停旧起新，失败自动回滚）
//  3. 探测真实出口 IP（自己实现 SOCKS5 握手，不引第三方库）
//  4. 生成节点 URI / 二维码
//
// 编译：go build -o urnetd .
// 运行：./urnetd        # 默认监听 127.0.0.1:8877
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/skip2/go-qrcode"
)

// ---------- 配置 ----------

func home() string {
	h, _ := os.UserHomeDir()
	return h
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

// socksproxy 的文件名（Windows 带 .exe，不然 exec 找不到）
// Windows 上优先找 socksproxy.exe；也认没后缀的 socksproxy
// （旧版兜底路径本身就没写 .exe，用户手动拷过去常常没后缀）
func socksProxyNames() []string {
	if platformName() == "windows" {
		return []string{"socksproxy.exe", "socksproxy"}
	}
	return []string{"socksproxy"}
}

// 找 socksproxy 时探过的路径，报错时打印出来，省得用户猜
var binSearchPaths []string

func binSearchHint() string {
	if len(binSearchPaths) == 0 {
		return ""
	}
	return "（找过这些位置）:\n  " + strings.Join(binSearchPaths, "\n  ")
}

// 按「和 urnetd 同目录」→「app 包里的 Contents/Resources」→ PATH → 老版本固定目录 依次找。
// 不写死绝对路径，否则换机器/换用户名就找不到。
func defaultBinPath() string {
	names := socksProxyNames()
	var dirs []string
	if exe, err := os.Executable(); err == nil {
		if abs, err := filepath.Abs(exe); err == nil {
			exe = abs
		}
		dir := filepath.Dir(exe)
		dirs = append(dirs,
			dir,
			filepath.Join(dir, "..", "Resources"), // macOS .app：Contents/MacOS → Contents/Resources
			filepath.Join(dir, "..", "Resources", "bin"),
		)
	}
	// 老版本把 socksproxy 放在这个固定目录，作为最后兜底
	dirs = append(dirs, filepath.Join(home(), "Dev", "personal", "tools", "bin"))

	var cands []string
	for _, d := range dirs {
		for _, n := range names {
			cands = append(cands, filepath.Join(d, n))
		}
	}
	binSearchPaths = append(binSearchPaths, cands...)
	for _, p := range cands {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			binSearchPaths = append(binSearchPaths, "PATH: "+p)
			return p
		}
	}
	if len(cands) > 0 {
		return cands[0]
	}
	return names[0]
}

// appVersion 打在 release notes 和 banner 里，方便确认对方跑的是哪个版本
const appVersion = "1.2.0"

var (
	binPath    = env("URNET_BIN", defaultBinPath())
	authState  = env("URNET_AUTH_STATE", defaultAuthState())
	socksUser  = env("URNET_SOCKS_USER", "urnet")
	proxyPort  = envInt("URNET_PORT", 9999)
	listenAddr = env("URNETD_LISTEN", "127.0.0.1:8877")
	confFile   = env("URNETD_CONF", defaultConfPath())
	qrCache    = filepath.Join(os.TempDir(), "urnetd-qr.png")
)

// ---------- 状态 ----------

type Ring struct {
	mu    sync.Mutex
	lines []string
	max   int
}

func NewRing(max int) *Ring { return &Ring{max: max} }

func (r *Ring) Add(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, s)
	if len(r.lines) > r.max {
		r.lines = r.lines[len(r.lines)-r.max:]
	}
}

// note 记录 urnetd 自己的操作：既进环形日志（页面上能看到），
// 也打到 stdout（落进 /tmp/urnetd.log）。代理的输出量很大，
// 400 行的环形缓冲很快就会被冲掉，单独留一份才查得到。
// tailLog 取最近几条子进程输出，用在报错里
func (s *Server) tailLog(n int) string {
	lines := s.logs.Tail(n)
	if len(lines) == 0 {
		return ""
	}
	return "\nsocksproxy 最后的输出:\n  " + strings.Join(lines, "\n  ")
}

func (s *Server) note(msg string) {
	s.logs.Add(msg)
	fmt.Println(msg)
}

func (r *Ring) Tail(n int) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n <= 0 || n > len(r.lines) {
		n = len(r.lines)
	}
	out := make([]string, n)
	copy(out, r.lines[len(r.lines)-n:])
	return out
}

type Region struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type Server struct {
	opMu       sync.Mutex // 串行化 start/stop/switch
	port       int        // 0 means the legacy single-country port
	isolated   bool       // subscription workers must not overwrite the primary country
	retired    bool
	accountID  string   // empty is the legacy account; immutable on subscription workers
	credential [32]byte // revision actually loaded by the running process

	mu             sync.Mutex
	cmd            *exec.Cmd
	done           chan struct{}
	country        string
	running        bool
	ready          bool
	busy           bool
	lastErr        string
	pid            int
	started        time.Time
	exitIP         string
	exitCity       string
	exitCC         string
	latency        int64
	exitVerifiedAt time.Time
	probeErr       string
	// exitHistory keeps a small, recent sample of the upstream exits observed
	// through this logical node. The SOCKS port remains stable while the
	// upstream provider/IP may change between connections.
	exitHistory []exitObservation
	probeDone   chan struct{}
	crashes     int

	logs *Ring

	rMu       sync.Mutex
	regions   []Region
	regionsAt time.Time
	regionsID string
}

type exitObservation struct {
	IP        string    `json:"ip"`
	City      string    `json:"city,omitempty"`
	Country   string    `json:"country,omitempty"`
	LatencyMs int64     `json:"latencyMs,omitempty"`
	Observed  time.Time `json:"observedAt"`
}

const maxExitObservations = 4
const defaultExitProbeInterval = 24 * time.Hour

// exitProbeInterval keeps the routine probe quiet by default. Operators can
// shorten it for diagnostics without changing the saved configuration.
func exitProbeInterval() time.Duration {
	if raw := strings.TrimSpace(os.Getenv("URNET_EXIT_PROBE_INTERVAL")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d >= time.Minute {
			return d
		}
	}
	return defaultExitProbeInterval
}

func NewServer() *Server {
	return &Server{logs: NewRing(400)}
}

func (s *Server) proxyPort() int {
	if s.port != 0 {
		return s.port
	}
	return proxyPort
}

type savedConf struct {
	Accounts       []accountProfile `json:"accounts,omitempty"`
	PrimaryAccount string           `json:"primaryAccount,omitempty"`
	DefaultName    string           `json:"defaultName,omitempty"`
	Country        string           `json:"country,omitempty"`
	Salt           string           `json:"salt,omitempty"`
	PassHash       string           `json:"passHash,omitempty"`
	PublicHost     string           `json:"publicHost,omitempty"`
	SocksPass      string           `json:"socksPass,omitempty"`
	// 可选：记住账号密码用于自动续期（明文，文件 0600）
	UserAuth string `json:"userAuth,omitempty"`
	Password string `json:"password,omitempty"`
}

// 老版本代码里写死的 SOCKS5 密码。只在升级已有的旧配置时沿用，
// 保证之前导入到客户端的节点不失效；新装用户一律随机生成。
const legacySocksPass = "0n1fTlEE71Yc76"

var (
	socksPassOnce sync.Once
	socksPassVal  string
)

// socksPassword 决定代理端口用哪个 SOCKS5 密码：环境变量 > 配置 > 新生成
func socksPassword() string {
	if v := os.Getenv("URNET_SOCKS_PASS"); v != "" {
		return v
	}
	socksPassOnce.Do(func() {
		confMu.Lock()
		defer confMu.Unlock()
		c := loadConf()
		if c.SocksPass != "" {
			socksPassVal = c.SocksPass
			return
		}
		if c.PassHash != "" || c.Salt != "" {
			c.SocksPass = legacySocksPass
		} else {
			c.SocksPass = randomPassword(14)
		}
		saveConf(c)
		socksPassVal = c.SocksPass
	})
	return socksPassVal
}

// Serialize read-modify-write so unrelated edits never drop account changes.
var confMu sync.Mutex

func updateConf(edit func(*savedConf)) error {
	confMu.Lock()
	defer confMu.Unlock()
	c := loadConf()
	edit(&c)
	return saveConf(c)
}

func loadConf() savedConf {
	// 老版本把配置写在开发目录，发现旧文件就搬过来（密码等设置不丢）。
	// 只在用默认路径时迁移，避免把旧配置误灌进用户自己指定的 URNETD_CONF。
	if confFile == defaultConfPath() {
		if _, err := os.Stat(confFile); os.IsNotExist(err) {
			if legacy := legacyConfPath(); legacy != "" {
				if b, err := os.ReadFile(legacy); err == nil {
					var c savedConf
					if json.Unmarshal(b, &c) == nil {
						saveConf(c)
						return c
					}
				}
			}
		}
	}
	var c savedConf
	if b, err := os.ReadFile(confFile); err == nil {
		json.Unmarshal(b, &c)
	}
	return c
}

// Refuse to overwrite a damaged file, including during background updates.
func checkConfFile() error {
	raw, err := os.ReadFile(confFile)
	if os.IsNotExist(err) {
		return nil
	}
	var current *savedConf
	if err != nil || json.Unmarshal(raw, &current) != nil || current == nil {
		return errors.New("原配置无法读取，已阻止覆盖，请检查 urnetd.json")
	}
	return nil
}

func saveConf(c savedConf) error {
	if err := checkConfFile(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(confFile), 0o755); err != nil {
		return err
	}
	// 含口令哈希，只给属主读写
	return writePrivateFile(confFile, b)
}

// 出口选择里「让网络挑最好的」用这个哨兵值存盘；展示时翻成中文
const bestCountry = "__best__"
const bestLabel = "最佳可用"

func isBestPick(c string) bool { return c == bestCountry || c == bestLabel }

func countryLabel(c string) string {
	if isBestPick(c) {
		return bestLabel
	}
	return c
}

// 老的 socksproxy 没有 --best-available，探测一次缓存结果
var bestProbeDone, bestProbeOK bool
var bestProbeMu sync.Mutex

func supportsBestAvailable() bool {
	bestProbeMu.Lock()
	defer bestProbeMu.Unlock()
	if bestProbeDone {
		return bestProbeOK
	}
	bestProbeDone = true
	if _, err := os.Stat(binPath); err != nil {
		return false
	}
	out, _ := exec.Command(binPath, "--help").CombinedOutput()
	if len(out) == 0 {
		out, _ = exec.Command(binPath, "-h").CombinedOutput()
	}
	bestProbeOK = strings.Contains(string(out), "best-available")
	return bestProbeOK
}

func loadCountry() string {
	if c := loadConf(); c.Country != "" {
		return c.Country
	}
	return "Japan"
}

// saveCountry 必须是读-改-写：早先直接覆盖整个结构体会把口令字段冲掉
func saveCountry(country string) {
	_ = updateConf(func(c *savedConf) { c.Country = country })
}

// ---------- 端口与地址工具 ----------

func portBusy(port int) bool {
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 700*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// addrBusy 判断某个监听地址的端口上是否已经有服务
func addrBusy(addr string) bool {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 700*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// 排除 Clash / Surge 之类 TUN 的假 IP 与链路本地地址
func isBadIP(s string) bool {
	return strings.HasPrefix(s, "198.18.") || strings.HasPrefix(s, "198.19.") ||
		strings.HasPrefix(s, "169.254.") || s == "" || s == "<nil>"
}

func lanAddrs() (primary string, all []string) {
	primary = primaryIP()
	ifaces, err := net.Interfaces()
	if err != nil {
		return primary, []string{primary}
	}
	for _, ifc := range ifaces {
		if ignoreIface(ifc.Name) {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipn.IP.To4()
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			s := ip.String()
			if isBadIP(s) {
				continue // Clash 等 TUN 的假 IP
			}
			all = append(all, s)
		}
	}
	if primary != "" && !isBadIP(primary) {
		found := false
		for _, a := range all {
			if a == primary {
				found = true
			}
		}
		if !found {
			all = append([]string{primary}, all...)
		} else {
			sort.SliceStable(all, func(i, j int) bool { return all[i] == primary && all[j] != primary })
		}
	}
	if len(all) == 0 && primary != "" {
		all = []string{primary}
	}
	return primary, all
}

// ---------- JWT ----------

func jwtDaysLeft(path string) int {
	tok, err := readByJwt(path)
	if err != nil {
		return -1
	}
	info, err := decodeJwt(tok)
	if err != nil || info.Expired {
		return -1
	}
	return info.DaysLeft
}

// ---------- 极简 SOCKS5 客户端（用户名/密码认证） ----------

func socks5Dial(proxyAddr, user, pass, host string, port int, timeout time.Duration) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(timeout))
	fail := func(e error) (net.Conn, error) { conn.Close(); return nil, e }

	// greeting: 5, 2 methods: no-auth + user/pass
	if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
		return fail(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return fail(err)
	}
	if buf[0] != 0x05 {
		return fail(errors.New("socks 版本不匹配"))
	}
	switch buf[1] {
	case 0x00: // 无需认证
	case 0x02: // RFC1929
		req := []byte{0x01, byte(len(user))}
		req = append(req, user...)
		req = append(req, byte(len(pass)))
		req = append(req, pass...)
		if _, err := conn.Write(req); err != nil {
			return fail(err)
		}
		rep := make([]byte, 2)
		if _, err := io.ReadFull(conn, rep); err != nil {
			return fail(err)
		}
		if rep[1] != 0x00 {
			return fail(errors.New("socks 认证失败"))
		}
	default:
		return fail(fmt.Errorf("socks 不支持的认证方式 %d", buf[1]))
	}

	// CONNECT（域名交给代理端解析）
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port&0xff))
	if _, err := conn.Write(req); err != nil {
		return fail(err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return fail(err)
	}
	if head[1] != 0x00 {
		return fail(fmt.Errorf("socks CONNECT 被拒绝，code=%d", head[1]))
	}
	// 吃掉绑定地址
	var skip int
	switch head[3] {
	case 0x01:
		skip = 4
	case 0x04:
		skip = 16
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return fail(err)
		}
		skip = int(l[0])
	default:
		return fail(errors.New("socks 回复地址类型未知"))
	}
	if _, err := io.ReadFull(conn, make([]byte, skip+2)); err != nil {
		return fail(err)
	}
	conn.SetDeadline(time.Time{})
	return conn, nil
}

type ipInfo struct {
	IP      string `json:"ip"`
	City    string `json:"city"`
	Country string `json:"country"`
}

func probeExit(port int) (ipInfo, int64, error) {
	host := env("URNET_BIND_HOST", "0.0.0.0")
	if host == "0.0.0.0" {
		host = "127.0.0.1"
	} else if host == "::" {
		host = "::1"
	}
	proxyAddr := net.JoinHostPort(host, strconv.Itoa(port))
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			h, p, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			pn, _ := strconv.Atoi(p)
			return socks5Dial(proxyAddr, socksUser, socksPassword(), h, pn, 10*time.Second)
		},
		TLSClientConfig: &tls.Config{ServerName: "ipinfo.io"},
	}
	client := &http.Client{Transport: tr, Timeout: 25 * time.Second}
	start := time.Now()
	resp, err := client.Get("https://ipinfo.io/json")
	if err != nil {
		return ipInfo{}, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return ipInfo{}, 0, err
	}
	var info ipInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return ipInfo{}, 0, err
	}
	return info, time.Since(start).Milliseconds(), nil
}

// ---------- 进程管理 ----------

func (s *Server) pump(r io.Reader, readyCh chan struct{}) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 256*1024)
	once := sync.Once{}
	for sc.Scan() {
		line := sc.Text()
		s.logs.Add(line)
		// 同时打到 urnetd 自己的 stdout：app / 重定向日志里也能查
		fmt.Println("[socksproxy] " + line)
		if strings.Contains(line, "socks5 server is listening") {
			once.Do(func() { close(readyCh) })
		}
	}
}

func (s *Server) killExternal() {
	// 端口被脚本或旧进程占着时清掉它（平台各自实现）
	if killSquatters(binPath) {
		time.Sleep(600 * time.Millisecond)
	}
}

func (s *Server) startLocked(country string) error {
	port := s.proxyPort()
	if _, err := os.Stat(binPath); err != nil {
		return fmt.Errorf("找不到 socksproxy: %s%s\n把 socksproxy 放到 urnetd 旁边（同一目录），或用 URNET_BIN 指定", binPath, binSearchHint())
	}
	id := s.accountID
	path := accountPath(id)
	if id != "" {
		if _, ok := loadConf().account(id); !ok {
			return errors.New("绑定账号不存在，请重新选择账号")
		}
	}
	if _, err := os.Stat(path); err != nil {
		return errors.New("账号凭据不可用，请到「账号」页重新登录")
	}
	if portBusy(port) {
		return fmt.Errorf("端口 %d 被占用，请修改端口或停止占用程序", port)
	}

	revision := credentialRevision(path)
	args := []string{
		"--auth-state", path,
		"--addr", net.JoinHostPort(env("URNET_BIND_HOST", "0.0.0.0"), strconv.Itoa(port)),
		"--socks-user", socksUser,
		"--socks-password", socksPassword(),
	}
	if isBestPick(country) {
		if !supportsBestAvailable() {
			return fmt.Errorf("当前 socksproxy 不支持 --best-available，请换成 1.1.5 及以后的打包版本")
		}
		args = append(args, "--best-available")
	} else {
		args = append(args, "--country", country)
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		return err
	}
	cmd := exec.Command(binPath, args...)
	cmd.Stdout = pw
	cmd.Stderr = pw
	setProcAttr(cmd)
	if err := cmd.Start(); err != nil {
		pw.Close()
		pr.Close()
		return err
	}
	pw.Close()

	readyCh := make(chan struct{})
	go s.pump(pr, readyCh)
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	select {
	case <-readyCh:
	case err := <-exited:
		pr.Close()
		return fmt.Errorf("代理启动失败: %v%s", err, s.tailLog(8))
	case <-time.After(25 * time.Second):
		stopProc(cmd, true)
		pr.Close()
		// 不能 Wait：子进程要是卡在内核 open() 里，Wait 会跟着一起挂住
		return errors.New("启动超时，socksproxy 没有任何输出。\n" +
			"最常见的原因是 macOS 不让读 URnetwork App 的凭据文件（跨 App 容器权限，open 会一直卡住）。\n" +
			"解决办法（选一个）：\n" +
			"  1) 把下面这个文件复制到 " + filepath.Join(filepath.Dir(confFile), "auth_state") + "，再重启 App：\n" +
			"     " + path + "\n" +
			"  2) 系统设置 → 隐私与安全性 → 完全磁盘访问，把 URnetwork Console 加进去并勾选\n" +
			"  3) 面板「账号」里用一次性授权码登录" + s.tailLog(8))
	}

	done := make(chan struct{})
	probeDone := make(chan struct{})
	s.mu.Lock()
	s.cmd = cmd
	s.credential = revision
	s.done = done
	s.probeDone = probeDone
	s.pid = cmd.Process.Pid
	s.country = country
	s.running = true
	s.ready = true
	s.started = time.Now()
	s.exitIP, s.exitCity, s.exitCC, s.latency = "", "", "", 0
	s.exitVerifiedAt = time.Time{}
	s.exitHistory = nil
	s.probeErr = ""
	s.lastErr = ""
	s.mu.Unlock()
	resetNodeProbeState(port)

	if !s.isolated {
		saveCountry(country)
	}
	s.note("[urnetd] 已启动 " + country + "，pid " + strconv.Itoa(cmd.Process.Pid))

	// 唯一的 Wait 点：进程退出后释放管道并更新状态
	go func() {
		<-exited
		pr.Close()

		s.mu.Lock()
		unexpected := s.cmd == cmd
		if unexpected {
			s.running = false
			s.ready = false
			s.pid = 0
			s.crashes++
			s.lastErr = "代理进程意外退出"
		}
		country := s.country
		crashes := s.crashes
		s.mu.Unlock()
		close(done)

		// 非用户主动停止的情况：自动重试，最多 3 次，避免静默断网
		if unexpected && crashes <= 3 {
			s.note("[urnetd] 进程意外退出，8 秒后自动重启（第 " + strconv.Itoa(crashes) + " 次）")
			go func() {
				time.Sleep(8 * time.Second)
				s.opMu.Lock()
				s.mu.Lock()
				stillDown := !s.running && !s.busy && !s.retired && s.cmd == cmd
				s.mu.Unlock()
				if stillDown {
					s.switchLocked(country)
				}
				s.opMu.Unlock()
			}()
		} else if unexpected {
			s.note("[urnetd] 连续失败 3 次，停止重试")
			s.mu.Lock()
			s.lastErr = "连续启动失败，请检查凭据是否过期"
			s.mu.Unlock()
		}
	}()

	go s.refreshExitLoop(probeDone)
	return nil
}

func (s *Server) refreshExit(done <-chan struct{}) {
	info, ms, err := probeExit(s.proxyPort())
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running || s.probeDone != done {
		return
	}
	if err != nil {
		// 探测失败只是暂时现象（建连中、切换中），不写进 lastErr，
		// 否则界面上会一直挂着一条已经过期的错误。
		s.probeErr = err.Error()
		return
	}
	s.exitIP = info.IP
	s.exitCity = info.City
	s.exitCC = info.Country
	s.latency = ms
	s.exitVerifiedAt = time.Now()
	s.probeErr = ""
	s.lastErr = ""
	now := s.exitVerifiedAt
	for i := range s.exitHistory {
		if s.exitHistory[i].IP == info.IP {
			s.exitHistory[i] = exitObservation{IP: info.IP, City: info.City, Country: info.Country, LatencyMs: ms, Observed: now}
			return
		}
	}
	s.exitHistory = append([]exitObservation{{IP: info.IP, City: info.City, Country: info.Country, LatencyMs: ms, Observed: now}}, s.exitHistory...)
	if len(s.exitHistory) > maxExitObservations {
		s.exitHistory = s.exitHistory[:maxExitObservations]
	}
}

// Keep the UI honest about dynamic upstream exits. One logical country node
// can observe several provider IPs over time, so refresh periodically while
// the worker is alive and expose the recent sample instead of claiming a
// fixed endpoint.
func (s *Server) refreshExitLoop(done <-chan struct{}) {
	s.refreshExit(done)
	t := time.NewTicker(exitProbeInterval())
	defer t.Stop()
	for {
		select {
		case <-t.C:
			s.mu.Lock()
			running := s.running && !s.retired && s.probeDone == done
			s.mu.Unlock()
			if !running {
				return
			}
			s.refreshExit(done)
		case <-done:
			return
		}
	}
}

func (s *Server) stopLocked() {
	s.mu.Lock()
	cmd := s.cmd
	done := s.done
	probeDone := s.probeDone
	s.cmd = nil
	s.done = nil
	s.probeDone = nil
	s.running = false
	s.ready = false
	s.mu.Unlock()
	if probeDone != nil {
		close(probeDone)
	}
	// A stopped or replaced process must never keep quality data for the old
	// session. The next process on this port starts with an unknown score.
	resetNodeProbeState(s.proxyPort())
	if cmd == nil || cmd.Process == nil {
		return
	}
	stopProc(cmd, false)
	if done != nil {
		select {
		case <-done:
		case <-time.After(6 * time.Second):
			stopProc(cmd, true)
			<-done
		}
	}
	s.mu.Lock()
	s.pid = 0
	s.mu.Unlock()
	s.note("[urnetd] 已停止")
}

// Switch 是用户触发的切换：清零崩溃计数后走完整流程
func (s *Server) Switch(country string) {
	s.mu.Lock()
	s.crashes = 0
	s.mu.Unlock()
	s.switchTo(country)
}

func (s *Server) switchTo(country string) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.switchLocked(country)
}

func (s *Server) switchLocked(country string) {
	s.mu.Lock()
	retired := s.retired
	s.mu.Unlock()
	if retired {
		return
	}

	s.mu.Lock()
	s.busy = true
	prev := s.country
	s.lastErr = ""
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.busy = false
		s.mu.Unlock()
	}()

	s.stopLocked()
	time.Sleep(400 * time.Millisecond)

	if err := s.startLocked(country); err != nil {
		s.mu.Lock()
		s.lastErr = err.Error()
		s.mu.Unlock()
		s.note("[urnetd] 切换到 " + country + " 失败: " + err.Error())
		if prev != "" && prev != country {
			s.note("[urnetd] 回滚到 " + prev)
			if err2 := s.startLocked(prev); err2 != nil {
				s.note("[urnetd] 回滚也失败: " + err2.Error())
			}
		}
		return
	}
}

// ---------- 地区列表 ----------

func (s *Server) loadRegions(force bool) ([]Region, error) {
	s.mu.Lock()
	id := s.accountID
	s.mu.Unlock()
	// On first setup the legacy account can be empty. A valid secondary
	// account may still supply the directory for subscription-only usage.
	if _, err := os.Stat(accountPath(id)); err != nil || jwtDaysLeft(accountPath(id)) < 0 {
		c := loadConf()
		for _, a := range c.profiles() {
			if usableAccount(c, a.ID) == nil {
				id = a.ID
				break
			}
		}
	}

	s.rMu.Lock()
	if !force && id == s.regionsID && time.Since(s.regionsAt) < 10*time.Minute && len(s.regions) > 0 {
		out := s.regions
		s.rMu.Unlock()
		return out, nil
	}
	s.rMu.Unlock()

	tok, err := readByJwt(accountPath(id))
	if err != nil {
		return nil, errors.New("请先到「账号」页登录 URnetwork")
	}
	req, err := http.NewRequest("GET", apiBaseURL()+"/network/provider-locations", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := (&http.Client{Timeout: 25 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("地区列表获取失败（HTTP %d），请检查账号授权", resp.StatusCode)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))

	var payload struct {
		Locations []struct {
			Type  string `json:"location_type"`
			Name  string `json:"name"`
			Count int    `json:"provider_count"`
		} `json:"locations"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, err
	}
	var out []Region
	for _, l := range payload.Locations {
		if l.Type == "country" {
			out = append(out, Region{Name: l.Name, Count: l.Count})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })

	s.rMu.Lock()
	s.regionsID = id
	s.regions = out
	s.regionsAt = time.Now()
	s.rMu.Unlock()
	return out, nil
}

// ---------- 二维码 ----------

func makeQR(uri string) error {
	// 纯 Go 实现，不再依赖 python3 / qrencode，打包成 app 也能独立工作
	png, err := qrcode.Encode(uri, qrcode.Medium, 560)
	if err != nil {
		return err
	}
	return os.WriteFile(qrCache, png, 0o644)
}

// ---------- HTTP ----------

func (s *Server) nodeURI(host string) string {
	s.mu.Lock()
	c := s.country
	s.mu.Unlock()
	if c == "" {
		c = "unknown"
	}
	name := strings.ReplaceAll("URnetwork-"+c, " ", "%20")
	return fmt.Sprintf("socks5://%s:%s@%s:%d#%s", socksUser, socksPassword(), host, proxyPort, name)
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	primary, addrs := lanAddrs()
	c := loadConf()
	s.mu.Lock()
	state := map[string]any{
		"country":       countryLabel(s.country),
		"best":          isBestPick(s.country),
		"bestSupported": supportsBestAvailable(),
		"authState":     accountPath(s.accountID),
		"accountId":     s.accountID,
		"accountName":   c.accountName(s.accountID),
		"version":       appVersion,
		"authLocal":     filepath.Join(filepath.Dir(confFile), "auth_state"),
		"running":       s.running,
		"ready":         s.ready,
		"busy":          s.busy,
		"pid":           s.pid,
		"port":          proxyPort,
		"exitIp":        s.exitIP,
		"exitCity":      s.exitCity,
		"exitCC":        s.exitCC,
		"latencyMs":     s.latency,
		"exitHistory":   append([]exitObservation(nil), s.exitHistory...),
		"lastErr":       s.lastErr,
		"probeErr":      s.probeErr,
		"primary":       primary,
		"addrs":         addrs,
		"jwtDays":       jwtDaysLeft(accountPath(s.accountID)),
		"canPush":       supportsAppImport(),
		"platform":      platformName(),
		"publicHost":    c.PublicHost,
		"nodeHost":      nodeHostFrom(""),
	}
	if !s.exitVerifiedAt.IsZero() {
		state["exitVerifiedAt"] = s.exitVerifiedAt
	}
	if !s.started.IsZero() {
		state["uptimeSec"] = int(time.Since(s.started).Seconds())
	}
	s.mu.Unlock()

	s.rMu.Lock()
	state["regionCount"] = len(s.regions)
	s.rMu.Unlock()

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(state)
}

func (s *Server) handleRegions(w http.ResponseWriter, r *http.Request) {
	list, err := s.loadRegions(r.URL.Query().Get("refresh") == "1")
	if err != nil {
		w.WriteHeader(502)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(list)
}

func (s *Server) handleSwitch(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	var body struct {
		Country string `json:"country"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Country) == "" {
		w.WriteHeader(400)
		json.NewEncoder(w).Encode(map[string]string{"error": "缺少 country"})
		return
	}
	s.mu.Lock()
	busy := s.busy
	s.mu.Unlock()
	if busy {
		w.WriteHeader(409)
		json.NewEncoder(w).Encode(map[string]string{"error": "正在切换，请稍候"})
		return
	}
	go s.Switch(strings.TrimSpace(body.Country))
	json.NewEncoder(w).Encode(map[string]any{"ok": true, "started": body.Country})
}

func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.stopLocked()
	json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

func (s *Server) handleStart(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	busy := s.busy
	running := s.running
	c := s.country
	s.mu.Unlock()
	if busy || running {
		w.WriteHeader(409)
		json.NewEncoder(w).Encode(map[string]string{"error": "已在运行或正在切换"})
		return
	}
	if c == "" {
		c = loadCountry()
	}
	go s.Switch(c)
	json.NewEncoder(w).Encode(map[string]any{"ok": true, "country": c})
}

// ---------- 对外地址（远端部署时手机要用的那个地址） ----------

var (
	pubMu  sync.Mutex
	pubVal string
	pubAt  time.Time
)

// publicIP 问公共接口要本机的公网出口 IP（直连，不走自己的代理）
func publicIP() string {
	pubMu.Lock()
	defer pubMu.Unlock()
	if pubVal != "" && time.Since(pubAt) < 10*time.Minute {
		return pubVal
	}
	resp, err := (&http.Client{Timeout: 6 * time.Second}).Get("https://api.ipify.org")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
	ip := strings.TrimSpace(string(b))
	if net.ParseIP(ip) == nil {
		return ""
	}
	pubVal, pubAt = ip, time.Now()
	return ip
}

// configuredHost 取配置里的对外地址，auto 表示自动查公网 IP
func configuredHost() string {
	h := os.Getenv("URNET_PUBLIC_HOST")
	if h == "" {
		h = loadConf().PublicHost
	}
	if h == "auto" {
		return publicIP()
	}
	return h
}

// nodeHostFrom 决定二维码/URI 里写哪个地址：
// 显式传入 > 配置的对外地址 > 默认路由网卡地址
func nodeHostFrom(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if h := configuredHost(); h != "" {
		return h
	}
	primary, _ := lanAddrs()
	return primary
}

func isHostname(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if part == "" || len(part) > 63 {
			return false
		}
		for _, r := range part {
			ok := r == '-' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
			if !ok {
				return false
			}
		}
	}
	return true
}

func (s *Server) handlePublicHost(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method == "POST" {
		var body struct {
			Host string `json:"host"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "参数错误"})
			return
		}
		h := strings.TrimSpace(body.Host)
		if h != "" && h != "auto" && net.ParseIP(h) == nil && !isHostname(h) {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "不是合法的 IP 或域名"})
			return
		}
		if err := updateConf(func(c *savedConf) { c.PublicHost = h }); err != nil {
			w.WriteHeader(500)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
	}
	json.NewEncoder(w).Encode(map[string]string{
		"publicHost": loadConf().PublicHost,
		"effective":  configuredHost(),
	})
}

func (s *Server) handleNode(w http.ResponseWriter, r *http.Request) {
	host := nodeHostFrom(r.URL.Query().Get("host"))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(map[string]string{"uri": s.nodeURI(host), "host": host})
}

func (s *Server) handleQR(w http.ResponseWriter, r *http.Request) {
	host := nodeHostFrom(r.URL.Query().Get("host"))
	uri := s.nodeURI(host)
	if err := makeQR(uri); err != nil {
		w.WriteHeader(501)
		w.Write([]byte(err.Error()))
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	http.ServeFile(w, r, qrCache)
}

// 本机一键导入：Shadowrocket 注册了 socks5:// scheme，
// 用 open 把 URI 交给系统即可弹出「添加节点」确认框。
func (s *Server) handlePush(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	host := nodeHostFrom(r.URL.Query().Get("host"))
	uri := s.nodeURI(host)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if !supportsAppImport() {
		w.WriteHeader(501)
		json.NewEncoder(w).Encode(map[string]string{
			"error": "当前系统没有可直接导入的代理客户端，请扫码或用复制 URI",
			"uri":   uri,
		})
		return
	}
	if err := openURL(uri); err != nil {
		w.WriteHeader(500)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error(), "uri": uri})
		return
	}
	s.note("[urnetd] 已推送到 Shadowrocket: " + host)
	json.NewEncoder(w).Encode(map[string]any{"ok": true, "uri": uri})
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	// Compatibility endpoint: keep imports bound to the original default account.
	// Never expose stored login secrets through a read API.
	if r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		info, tok, err := tokenStatus()
		c := loadConf()
		if err != nil {
			json.NewEncoder(w).Encode(map[string]any{"valid": false, "error": err.Error(), "path": authState, "hasCred": c.UserAuth != ""})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"valid": !info.Expired, "expiresAt": info.ExpiresAt.Format("2006-01-02 15:04"), "daysLeft": info.DaysLeft, "network": info.NetworkName, "finger": fingerprint(tok), "path": authState, "hasCred": c.UserAuth != ""})
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(405)
		return
	}
	s.handleAccounts(w, r)
}

func (s *Server) handleShutdown(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(map[string]any{"ok": true, "bye": true})
	s.note("[urnetd] 收到退出请求，正在停止")
	go func() {
		time.Sleep(200 * time.Millisecond)
		subscriptions.stopAll()
		s.opMu.Lock()
		s.stopLocked()
		s.opMu.Unlock()
		time.Sleep(300 * time.Millisecond)
		os.Exit(0)
	}()
}

// ---------- Clash / mihomo 订阅 ----------

func yamlQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// clashYAML 生成只含一个节点的最小可用配置。
// 故意不写 mixed-port 等端口字段：Clash Verge 会用自己设置里的端口覆盖，
// 写死反而容易和用户已有配置打架。
func (s *Server) clashYAML(host string) string {
	s.mu.Lock()
	country := s.country
	s.mu.Unlock()
	if country == "" {
		country = loadCountry()
	}
	name := "URnetwork-" + country
	var b strings.Builder
	b.WriteString("# 由 urnetd 生成 —— 只是一个本地 SOCKS5 节点，分流规则请在客户端里配\n")
	b.WriteString("dns:\n")
	b.WriteString("  # 客户端若开了 dns.respect-rules，缺这一项会被 mihomo 判为无效配置\n")
	b.WriteString("  proxy-server-nameserver:\n")
	b.WriteString("    - 223.5.5.5\n")
	b.WriteString("    - 1.1.1.1\n")
	b.WriteString("proxies:\n")
	b.WriteString("  - name: " + yamlQuote(name) + "\n")
	b.WriteString("    type: socks5\n")
	b.WriteString("    server: " + yamlQuote(host) + "\n")
	b.WriteString("    port: " + strconv.Itoa(proxyPort) + "\n")
	b.WriteString("    username: " + yamlQuote(socksUser) + "\n")
	b.WriteString("    password: " + yamlQuote(socksPassword()) + "\n")
	b.WriteString("    udp: true\n")
	b.WriteString("proxy-groups:\n")
	b.WriteString("  - name: \"URnetwork\"\n")
	b.WriteString("    type: select\n")
	b.WriteString("    proxies:\n")
	b.WriteString("      - " + yamlQuote(name) + "\n")
	b.WriteString("rules:\n")
	b.WriteString("  - MATCH,URnetwork\n")
	return b.String()
}

// handleSub 订阅地址：/sub/<token>.yaml，用令牌代替登录态
func (s *Server) handleSub(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" && r.Method != "HEAD" {
		w.WriteHeader(405)
		return
	}
	tok := strings.TrimPrefix(r.URL.Path, "/sub/")
	format := "clash"
	if strings.HasSuffix(tok, ".conf") {
		format = "qx"
		tok = strings.TrimSuffix(tok, ".conf")
	} else {
		tok = strings.TrimSuffix(tok, ".yaml")
	}
	if !checkSubToken(tok) {
		http.Error(w, "token 不对", http.StatusForbidden)
		return
	}
	if r.URL.Query().Get("transport") == "wss" {
		body, err := renderTunnelSubscription(format, r.URL.Query().Get("base"), subscriptions.snapshot())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if format == "clash" {
			w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		}
		if r.Method != "HEAD" {
			w.Write([]byte(body))
		}
		return
	}
	host := nodeHostFrom(r.URL.Query().Get("host"))
	if !validSubscriptionHost(host) {
		http.Error(w, "请设置有效的节点 IP 或域名", 400)
		return
	}
	nodes := subscriptions.snapshot()
	if len(nodes) > 0 || format == "qx" {
		body, err := renderSubscription(format, host, nodes, socksUser, socksPassword())
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if format == "clash" {
			w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		}
		if r.Method != "HEAD" {
			w.Write([]byte(body))
		}
		return
	}
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	// 客户端多半拿文件名当订阅名，所以带上地区
	s.mu.Lock()
	country := s.country
	s.mu.Unlock()
	if country == "" {
		country = "node"
	}
	fn := "URnetwork-" + strings.ReplaceAll(country, " ", "-") + ".yaml"
	w.Header().Set("Content-Disposition", "attachment; filename=\""+fn+"\"")
	w.Write([]byte(s.clashYAML(host)))
}

// pushSub 把订阅地址用某个客户端的深链推过去。
// Clash 系客户端都认 <scheme>://install-config?url=<订阅地址>，自己来拉配置。
func (s *Server) pushSub(w http.ResponseWriter, r *http.Request, scheme, clientName string) {
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	host := nodeHostFrom(r.URL.Query().Get("host"))
	_, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		port = "8877"
	}
	subURL := "http://127.0.0.1:" + port + "/sub/" + subToken() + ".yaml?host=" + url.QueryEscape(host)
	link := scheme + "://install-config?url=" + url.QueryEscape(subURL)
	s.mu.Lock()
	country := s.country
	s.mu.Unlock()
	if country != "" {
		link += "&name=" + url.QueryEscape("URnetwork-"+country)
	}
	if err := openURL(link); err != nil {
		w.WriteHeader(500)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error(), "subUrl": subURL})
		return
	}
	s.note("[urnetd] 已把订阅推给 " + clientName + ": " + host)
	json.NewEncoder(w).Encode(map[string]any{"ok": true, "subUrl": subURL, "link": link})
}

// 一键导入 Clash Verge
func (s *Server) handlePushClash(w http.ResponseWriter, r *http.Request) {
	s.pushSub(w, r, "clash", "Clash Verge")
}

// 一键导入 FlClash（它同时注册了 clash / clashmeta / flclash，用 flclash 才不歧义）
func (s *Server) handlePushFlClash(w http.ResponseWriter, r *http.Request) {
	s.pushSub(w, r, "flclash", "FlClash")
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	n := 200
	if v := r.URL.Query().Get("tail"); v != "" {
		if x, err := strconv.Atoi(v); err == nil {
			n = x
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(s.logs.Tail(n))
}

const urnetdLabel = "com.fangjiefeng.urnetd"

func selfPath() string {
	p, err := os.Executable()
	if err != nil {
		return "urnetd"
	}
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

func httpAlive() bool {
	c, err := net.DialTimeout("tcp", listenAddr, 800*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func main() {
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "install":
		doInstall()
	case "uninstall":
		doUninstall()
	case "version", "-v", "--version":
		fmt.Println("urnetd", appVersion, "("+platformName()+")")
		fmt.Println("  可执行文件:", selfPath())
		fmt.Println("  socksproxy:", binPath)
		if len(binSearchPaths) > 1 {
			fmt.Println("  查找顺序:")
			for _, p := range binSearchPaths {
				mark := " "
				if p == binPath {
					mark = "✓"
				}
				fmt.Println("   ", mark, p)
			}
		}
	case "token":
		doToken(os.Args[2:])
	case "set-password":
		pw := ""
		if len(os.Args) > 2 {
			pw = os.Args[2]
		}
		if pw == "" {
			pw = randomPassword(12)
			fmt.Println("生成随机密码:", pw)
		}
		if len(pw) < 6 {
			fmt.Fprintln(os.Stderr, "密码太短，至少 6 位")
			os.Exit(1)
		}
		if err := setPassword(pw); err != nil {
			fmt.Fprintln(os.Stderr, "写入失败:", err)
			os.Exit(1)
		}
		fmt.Println("面板密码已更新（旧会话立即失效，正在运行的服务无需重启）")
	case "-h", "--help", "help":
		fmt.Println("urnetd — URnetwork 出口管理器")
		fmt.Println()
		fmt.Println("用法:")
		fmt.Println("  ./urnetd              前台运行，默认 http://" + listenAddr)
		fmt.Println("  ./urnetd install      装成 LaunchAgent，登录自动启动")
		fmt.Println("  ./urnetd uninstall    卸载开机自启")
		fmt.Println("  ./urnetd app-start    同前台运行（launchd 用）")
		fmt.Println("  ./urnetd set-password <密码>   设置/修改面板密码（不带参数则随机生成）")
		fmt.Println("  ./urnetd token         查看凭据有效期")
		fmt.Println("  ./urnetd token show    打印完整 JWT（拷到别的机器用）")
		fmt.Println("  ./urnetd token import <文件|->   导入 JWT 或 .auth_state")
		fmt.Println()
		fmt.Println("环境变量: URNETD_LISTEN / URNET_PORT / URNET_BIN / URNET_AUTH_STATE")
		fmt.Println("          URNET_SOCKS_USER / URNET_SOCKS_PASS")
	default:
		serve()
	}
}

//go:embed help/authcode.png
var authCodeHelpEmbedded []byte

//go:embed help/volt.gif
var voltGIF []byte

// helpImage 优先读磁盘上的同目录文件，方便替换示意图而不用重新编译；
// 读不到就退回编译进二进制的那份。
//
// 可替换位置（按优先级）：
//
//	$URNET_HELP_IMG
//	<可执行文件目录>/help/authcode.png          （命令行版）
//	<.app>/Contents/Resources/help/authcode.png （app 版）
func helpImage() []byte {
	cands := []string{}
	if p := os.Getenv("URNET_HELP_IMG"); p != "" {
		cands = append(cands, p)
	}
	if exe, err := os.Executable(); err == nil {
		d := filepath.Dir(exe)
		cands = append(cands,
			filepath.Join(d, "help", "authcode.png"),
			filepath.Join(d, "..", "Resources", "help", "authcode.png"),
		)
	}
	for _, p := range cands {
		if b, err := os.ReadFile(p); err == nil && len(b) > 0 {
			return b
		}
	}
	return authCodeHelpEmbedded
}

func serve() {
	// 已经有实例在跑：不要再起一个（会撞端口），直接把浏览器叫起来
	if addrBusy(listenAddr) {
		fmt.Println("urnetd 已经在运行，直接打开面板:", "http://"+listenAddr)
		if os.Getenv("__CFBundleIdentifier") != "" {
			openURL("http://" + listenAddr)
		}
		return
	}

	s := NewServer()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-signals
		subscriptions.stopAll()
		s.opMu.Lock()
		s.mu.Lock()
		s.retired = true
		s.mu.Unlock()
		s.stopLocked()
		s.opMu.Unlock()
		os.Exit(0)
	}()

	if err := os.MkdirAll(filepath.Dir(confFile), 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	fmt.Printf("urnetd %s 监听 http://%s\n", appVersion, listenAddr)
	fmt.Printf("  socksproxy: %s\n", binPath)
	fmt.Printf("  auth_state: %s\n", authState)
	fmt.Printf("  代理端口:   %d\n", proxyPort)

	// 首次启动没有密码：如果是环境变量给了就直接用，否则提示去页面里设
	if err := checkConfFile(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if ensurePassword() {
		fmt.Println("  面板密码已按 URNETD_PASSWORD 写入")
	} else if loadConf().PassHash == "" {
		fmt.Println()
		if isLoopbackListen() {
			fmt.Println("  首次使用：浏览器打开 http://" + listenAddr + " 会引导你设置面板密码")
		} else {
			fmt.Println("  注意：还没设置面板密码，非本机访问会被拒绝")
			fmt.Println("  先执行: urnetd set-password <你的密码>")
		}
		fmt.Println()
	}

	// 双击 .app 启动时，LaunchServices 会注入 __CFBundleIdentifier。
	// 那种情况下启动完顺手把浏览器打开；由 launchd 用 app-start 拉起时不会触发。
	if os.Getenv("__CFBundleIdentifier") != "" {
		go func() {
			time.Sleep(900 * time.Millisecond)
			openURL("http://" + listenAddr)
		}()
	}

	// 启动时先把凭据弄到本地（macOS 跨 App 容器可能读不了）
	if p, err := ensureAuthState(authState); err != nil {
		authState = filepath.Join(filepath.Dir(confFile), "auth_state")
		fmt.Printf("  提示：读不到 URnetwork App 的凭据（%v），代理可能起不来。\n  手动把 .auth_state 复制到 %s 再重启即可。\n", err, filepath.Join(filepath.Dir(confFile), "auth_state"))
	} else if p != authState {
		authState = p
		fmt.Println("  凭据已复制到本地:", p)
	}
	s.mu.Lock()
	s.accountID = loadConf().PrimaryAccount
	s.mu.Unlock()

	// Never kill processes by executable path: other country workers use the same binary.
	if err := subscriptions.load(); err != nil {
		s.note("[urnetd] 订阅配置读取失败: " + err.Error())
	}
	go subscriptions.reconcile()
	go subscriptions.qualityLoop()

	go func() {
		time.Sleep(300 * time.Millisecond)
		s.Switch(loadCountry())
	}()

	// 预载地区列表，同时每 10 分钟自动刷新一次
	go func() {
		time.Sleep(2 * time.Second)
		s.loadRegions(false)
		for range time.Tick(10 * time.Minute) {
			s.loadRegions(true)
		}
	}()

	go s.watchAccounts()
	go s.renewAccounts()

	mux := http.NewServeMux()
	// 免登录：登录页与登录/登出接口
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			s.handleLoginPost(w, r)
			return
		}
		s.handleLoginPage(w, r)
	})
	mux.HandleFunc("/api/login", s.handleLoginPost)
	// 首次使用：还没设密码时，本机访问会被引到这里自己设一个
	mux.HandleFunc("/setup", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			s.handleSetupPost(w, r)
			return
		}
		s.handleSetupPage(w, r)
	})
	mux.HandleFunc("/logout", s.handleLogout)
	mux.HandleFunc("/api/logout", s.handleLogout)

	// 其余一律要登录
	mux.HandleFunc("/api/state", s.authWrap(s.handleState))
	mux.HandleFunc("/api/regions", s.authWrap(s.handleRegions))
	mux.HandleFunc("/api/switch", s.authWrap(s.handleSwitch))
	mux.HandleFunc("/api/stop", s.authWrap(s.handleStop))
	mux.HandleFunc("/api/start", s.authWrap(s.handleStart))
	mux.HandleFunc("/api/node", s.authWrap(s.handleNode))
	mux.HandleFunc("/api/qr", s.authWrap(s.handleQR))
	mux.HandleFunc("/api/push", s.authWrap(s.handlePush))
	mux.HandleFunc("/api/push-clash", s.authWrap(s.handlePushClash))
	mux.HandleFunc("/api/push-flclash", s.authWrap(s.handlePushFlClash))
	// 订阅地址用令牌鉴权，Clash 拉取时没有登录态
	mux.HandleFunc("/sub/", s.handleSub)
	mux.HandleFunc("/proxy/ws/", s.handleTunnel)
	mux.HandleFunc("/api/subscriptions", s.authWrap(s.handleSubscriptions))
	mux.HandleFunc("/api/subscription-probe", s.authWrap(s.handleSubscriptionProbe))
	mux.HandleFunc("/api/subscription-probe-status", s.authWrap(s.handleSubscriptionProbeStatus))
	mux.HandleFunc("/api/subscription-links", s.authWrap(s.handleSubscriptionLinks))
	mux.HandleFunc("/api/logs", s.authWrap(s.handleLogs))
	mux.HandleFunc("/api/shutdown", s.authWrap(s.handleShutdown))
	mux.HandleFunc("/api/host", s.authWrap(s.handlePublicHost))
	mux.HandleFunc("/api/accounts", s.authWrap(s.handleAccounts))
	mux.HandleFunc("/api/token", s.authWrap(s.handleToken))
	mux.HandleFunc("/api/login-cred", s.authWrap(s.handleAccounts))
	mux.HandleFunc("/api/auth-code", s.authWrap(s.handleAccounts))
	// 获取授权码的示意图（编译进二进制，离线也能看）
	mux.HandleFunc("/help/authcode.png", s.authWrap(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(helpImage())
	}))
	// 悬浮球用的动图
	mux.HandleFunc("/help/volt.gif", s.authWrap(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/gif")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(voltGIF)
	}))
	mux.HandleFunc("/", s.authWrap(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// 页面内嵌在二进制里，别让浏览器缓存旧版本
		w.Header().Set("Cache-Control", "no-store, must-revalidate")
		w.Write([]byte(page))
	}))

	srv := &http.Server{Addr: listenAddr, Handler: mux}
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// 自启管理、路由探测、打开链接等平台相关实现见 platform_*.go

const page = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>URnetwork 控制台</title>
<style>
:root{
  --bg:#141518; --side:#0e0f12; --card:#202227; --card2:#282b31; --line:rgba(255,255,255,.07);
  --text:#e9eaec; --muted:#8b8e95; --dim:#5f636b;
  --accent:#3b82f6; --ok:#34c759; --warn:#f5a524; --danger:#ef4444;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
  font:14px/1.55 -apple-system,BlinkMacSystemFont,"PingFang SC",Helvetica,sans-serif;
  -webkit-font-smoothing:antialiased}
.app{display:flex;min-height:100vh}
.side{width:210px;flex:0 0 210px;background:var(--side);border-right:1px solid var(--line);
  display:flex;flex-direction:column;padding:16px 12px;position:sticky;top:0;height:100vh}
.brand{display:flex;align-items:center;gap:9px;padding:2px 6px 18px}
.brand img{width:32px;height:32px;object-fit:contain}
.brand b{font-size:14px;font-weight:600}
.brand span{color:var(--dim);font-size:11px}
.nav{display:flex;align-items:center;gap:10px;padding:9px 10px;border-radius:10px;cursor:pointer;
  color:var(--muted);font-size:13.5px;user-select:none;margin-bottom:2px}
.nav:hover{background:rgba(255,255,255,.04);color:var(--text)}
.nav.on{background:var(--card2);color:var(--text);font-weight:500}
.nav svg{width:17px;height:17px;flex:0 0 17px}
.sidefoot{margin-top:auto;display:grid;gap:8px}
.refchip{font-family:ui-monospace,Menlo,monospace;font-size:11.5px;color:#9ac0fb;
  background:rgba(59,130,246,.12);border:1px solid rgba(59,130,246,.3);border-radius:8px;
  padding:6px 8px;cursor:pointer;text-align:center}
.refchip:hover{background:rgba(59,130,246,.2)}
main{flex:1;min-width:0;padding:18px 22px 96px}
.top{display:flex;align-items:center;gap:12px;margin-bottom:16px}
.top h1{font-size:17px;font-weight:600;margin:0}
.status{display:inline-flex;align-items:center;gap:7px;margin-left:auto;font-size:12.5px;
  color:var(--muted);background:var(--card);border:1px solid var(--line);border-radius:999px;padding:5px 12px}
.dot{width:7px;height:7px;border-radius:50%;background:var(--dim);display:inline-block}
.dot.on{background:var(--ok);box-shadow:0 0 0 3px rgba(52,199,89,.15)}
.dot.busy{background:var(--warn);box-shadow:0 0 0 3px rgba(245,165,36,.15)}
.dot.err{background:var(--danger);box-shadow:0 0 0 3px rgba(239,68,68,.15)}
.view{display:none}
.view.on{display:block}
</style>
<style>
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:16px}
.grid{display:grid;gap:14px;margin-bottom:14px}
.g3{grid-template-columns:1.7fr 1fr 1fr}
.g2{grid-template-columns:1.2fr 1fr}
@media(max-width:980px){.g3,.g2{grid-template-columns:1fr}}
.hd{display:flex;align-items:center;gap:8px;font-size:12.5px;color:var(--muted);margin-bottom:12px}
.hd .right{margin-left:auto;display:flex;gap:8px;align-items:center}
.big{font-size:26px;font-weight:600;letter-spacing:-.4px;line-height:1.25}
.sub{color:var(--muted);font-size:12px;margin-top:3px}
.chip{display:inline-flex;align-items:center;gap:5px;font-size:11.5px;padding:2px 9px;border-radius:999px;
  background:rgba(255,255,255,.06);color:var(--muted)}
.chip.ok{background:rgba(52,199,89,.14);color:#7ee2a0}
.chip.warn{background:rgba(245,165,36,.14);color:#f7c46b}
.chip.bad{background:rgba(239,68,68,.14);color:#ff8f8f}
.kv{display:flex;justify-content:space-between;gap:12px;font-size:12.5px;padding:5px 0;color:var(--muted)}
.kv b{color:var(--text);font-weight:500;max-width:64%;text-align:right;overflow:hidden;
  text-overflow:ellipsis;white-space:nowrap}
.bar{height:6px;border-radius:99px;background:rgba(255,255,255,.08);overflow:hidden;margin-top:12px}
.bar i{display:block;height:100%;width:0;border-radius:99px;
  background:linear-gradient(90deg,#3b82f6,#60a5fa);transition:width .4s}
.orb{width:72px;height:72px;border-radius:50%;border:1px solid rgba(255,255,255,.12);
  background:rgba(255,255,255,.05);display:grid;place-items:center;cursor:pointer;
  transition:.18s;flex:0 0 72px}
.orb:hover{background:rgba(255,255,255,.1);border-color:rgba(255,255,255,.2)}
.orb svg{width:26px;height:26px;fill:#e9eaec}
.orb.on{border-color:rgba(59,130,246,.5);background:rgba(59,130,246,.14)}
.orb.on svg{fill:#9ac0fb}
.btn{background:var(--card2);border:1px solid var(--line);color:var(--text);border-radius:10px;
  padding:8px 12px;font-size:12.5px;cursor:pointer;white-space:nowrap}
.btn:hover{border-color:rgba(255,255,255,.18);background:#2f3238}
.btn.p{background:var(--accent);border-color:var(--accent);color:#fff}
.btn.p:hover{background:#4b8ef7}
.btn.d{background:rgba(239,68,68,.12);border-color:rgba(239,68,68,.3);color:#ff9d9d}
.btn:disabled{opacity:.55;cursor:default}
input,select{font:inherit;font-size:13px;color:var(--text);background:#1a1c20;
  border:1px solid var(--line);border-radius:10px;padding:9px 11px;outline:none;min-width:0}
input:focus,select:focus{border-color:rgba(59,130,246,.55)}
input::placeholder{color:var(--dim)}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.row>input,.row>select{flex:1}
.rlist{display:grid;grid-template-columns:1fr 1fr;gap:4px;max-height:62vh;overflow:auto}
@media(max-width:980px){.rlist{grid-template-columns:1fr}}
.ritem{display:flex;align-items:center;gap:10px;padding:9px 12px;border-radius:10px;
  cursor:pointer;font-size:13px}
.ritem:hover{background:rgba(255,255,255,.05)}
.ritem.on{background:rgba(59,130,246,.16);color:#bcd7ff}
.ritem input{flex:0 0 auto;width:15px;height:15px;margin:0;accent-color:var(--accent)}
.ritem i{width:6px;height:6px;border-radius:50%;background:var(--dim);flex:0 0 6px}
.ritem.on i{background:var(--accent)}
.ritem label{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;cursor:pointer}
.ritem b{font-weight:400;color:var(--dim);font-size:11.5px}
.ritem.on b{color:#8fb9f7}
.ritem select{flex:0 0 auto;width:96px;padding:5px 7px;font-size:11px}
.uri{font-family:ui-monospace,Menlo,monospace;font-size:11.5px;background:#1a1c20;
  border:1px solid var(--line);border-radius:10px;padding:10px 12px;word-break:break-all;color:#c9ccd2}
#qr{display:block;width:166px;height:166px;background:#fff;border-radius:12px;padding:6px;margin:4px auto 8px}
pre{margin:0;background:#16181c;border:1px solid var(--line);border-radius:12px;padding:10px;
  font-size:11.5px;line-height:1.5;max-height:250px;overflow:auto;white-space:pre-wrap;
  word-break:break-all;color:#9aa0a9}
.err{color:#ff9d9d;font-size:12px;min-height:16px;margin-top:8px}
.muted{color:var(--muted);font-size:12px}
.field label{display:block;font-size:11.5px;color:var(--muted);margin-bottom:6px}
.cols2{display:grid;grid-template-columns:1fr 1fr;gap:8px}
@media(max-width:560px){.cols2{grid-template-columns:1fr}}
.chk{display:flex;align-items:center;gap:7px;font-size:12px;color:var(--muted);cursor:pointer}
.chk input{width:auto;padding:0;margin:0;accent-color:var(--accent)}
details.adv{margin-top:14px;border-top:1px solid var(--line);padding-top:12px}
details.adv summary{cursor:pointer;list-style:none;font-size:12.5px;color:var(--muted);
  display:flex;align-items:center;gap:7px}
details.adv summary::-webkit-details-marker{display:none}
details.adv summary::before{content:"\203A";font-size:15px;color:var(--dim);transition:.15s}
details.adv[open] summary::before{transform:rotate(90deg)}
details.adv summary:hover{color:var(--text)}
details.adv .advbody{display:grid;gap:14px;margin-top:14px}
details.howto{margin-top:10px}
details.howto summary{cursor:pointer;list-style:none;font-size:12px;color:#7fb0f7;
  display:inline-flex;align-items:center;gap:6px}
details.howto summary::-webkit-details-marker{display:none}
details.howto summary::before{content:"?";display:inline-grid;place-items:center;width:15px;height:15px;
  border:1px solid rgba(59,130,246,.5);border-radius:50%;font-size:10px}
details.howto ol{margin:10px 0 8px;padding-left:20px;font-size:12px;color:var(--muted);line-height:1.8}
details.howto ol b{color:var(--text);font-weight:500}
details.howto a{color:#7fb0f7}
details.howto img{display:block;width:100%;max-width:290px;border-radius:10px;
  border:1px solid var(--line);margin-top:6px}
.guide{display:flex;gap:14px;align-items:flex-start}
.guide .steps{display:grid;gap:9px;flex:1}
.guide .st{display:flex;gap:9px;font-size:13px;line-height:1.55;align-items:baseline}
.guide .n{width:19px;height:19px;flex:0 0 19px;border-radius:50%;background:rgba(59,130,246,.18);
  color:#9ac0fb;font-size:11px;display:inline-grid;place-items:center;position:relative;top:2px}
.guide a{color:#7fb0f7;text-decoration:none}
.guide a:hover{text-decoration:underline}
.guide code{font-family:ui-monospace,Menlo,monospace;background:rgba(59,130,246,.14);
  border-radius:5px;padding:1px 6px;color:#9ac0fb}
.guide .x{background:none;border:none;color:var(--dim);cursor:pointer;font-size:12px;padding:2px 4px}
.guide .x:hover{color:var(--text)}
.ball{position:fixed;right:24px;bottom:24px;width:78px;height:78px;border-radius:50%;cursor:grab;
  z-index:60;touch-action:none;user-select:none;filter:drop-shadow(0 10px 24px rgba(0,0,0,.55));
  transition:transform .16s}
.ball:active{cursor:grabbing}
.ball img{width:100%;height:100%;object-fit:contain;pointer-events:none}
.ball:hover{transform:scale(1.05)}
.ballmenu{position:fixed;right:26px;bottom:114px;width:236px;background:rgba(32,34,39,.98);
  border:1px solid var(--line);border-radius:14px;padding:12px;z-index:61;
  box-shadow:0 18px 40px rgba(0,0,0,.55);display:none}
.ballmenu.on{display:block}
.ballmenu .t{font-size:12px;color:var(--muted)}
.ballmenu .row{margin-top:8px}
.account-row{display:flex;align-items:center;justify-content:space-between;gap:16px;border-top:1px solid var(--line);padding:16px 0;flex-wrap:wrap}
.account-row:first-child{margin-top:12px}
.account-row:last-child{padding-bottom:0}
.account-row>div:first-child{flex:1 1 280px;min-width:0;overflow-wrap:anywhere}
.account-row .muted{margin-top:5px}
#account-feedback,#sub-edit-message{color:#94bcff;font-size:13px;margin-top:10px;overflow-wrap:anywhere}
#account-dialog{background:var(--card);color:var(--text);border:1px solid var(--line);border-radius:16px;padding:22px;width:min(450px,94vw);overflow-wrap:anywhere}
#account-dialog::backdrop{background:#08090cc2}
#account-form h2{font-size:17px;margin:0 0 16px}
#account-form .field{margin:0 0 14px}
#account-form input:not([type=checkbox]),#account-form select{width:100%}
#account-note{margin-top:10px}
.assignments{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(290px,100%),1fr));gap:8px}
.assignments label{display:flex;align-items:center;gap:10px;padding:9px 12px;background:#191c21;border-radius:10px;font-size:13px}
.assignments span{flex:1;overflow-wrap:anywhere}
.assignments select{width:52%;padding:7px}
.grid>.card,.ritem,.field{min-width:0}
#view-regions .card+.card{margin-top:14px}
#sub-status,#sub-quality,#s-account,.sub{overflow-wrap:anywhere}
.field>input,.field>select{max-width:100%}
@media(max-width:720px){
 .app{display:block}.side{position:static;flex-direction:row;align-items:center;justify-content:space-around;width:auto;height:auto;padding:8px 4px}
 .sidefoot{margin:0}.sidefoot>:not(#logout),.brand,.ball,.ballmenu{display:none}
 .nav{font-size:12px;flex-direction:column;gap:4px;padding:6px 9px;margin:0}
 main{padding:12px 10px 50px}.card{padding:13px}.hd{flex-wrap:wrap}
 .ritem{gap:6px;padding:8px}.ritem select{width:80px}.rlist{max-height:44vh}
 .row>input{flex-basis:120px}.row>select{flex-basis:130px}.btn{padding:8px 10px}
}
</style>
</head>
<body>
<div class="app">
  <aside class="side">
    <div class="brand">
      <img src="/help/volt.gif" alt="">
      <div><b>URnetwork</b><br><span>控制台</span></div>
    </div>
    <div class="nav on" data-view="dash">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><rect x="3" y="3" width="7" height="7" rx="1.6"/><rect x="14" y="3" width="7" height="7" rx="1.6"/><rect x="3" y="14" width="7" height="7" rx="1.6"/><rect x="14" y="14" width="7" height="7" rx="1.6"/></svg>
      仪表盘
    </div>
    <div class="nav" data-view="regions">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 2.5 15.4 0 18M12 3c-2.5 2.6-2.5 15.4 0 18"/></svg>
      地区
    </div>
    <div class="nav" data-view="node">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><rect x="4" y="4" width="6" height="6" rx="1.4"/><rect x="14" y="14" width="6" height="6" rx="1.4"/><path d="M10 7h4a3 3 0 0 1 3 3v4"/></svg>
      节点
    </div>
    <div class="nav" data-view="accounts">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><circle cx="9" cy="8" r="3.5"/><path d="M2 20v-2a6 5 0 0 1 6-5h2a6 5 0 0 1 6 5v2M15 5a3 3 0 0 1 0 6M18 14q4 1 4 6"/></svg>
      账号
    </div>
    <div class="nav" data-view="settings">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><circle cx="12" cy="12" r="3"/><path d="M20 12h1M3 12h1M12 3v1M12 20v1M17.7 6.3l.7-.7M5.6 18.4l.7-.7M17.7 17.7l.7.7M5.6 5.6l.7.7"/></svg>
      设置
    </div>
    <div class="sidefoot">
      <div class="refchip" id="refchip" title="点击复制推荐码">推荐码 5CAI7C</div>
      <div class="muted" id="ver" style="text-align:center;font-size:11px">—</div>
      <button class="btn" id="logout">退出登录</button>
    </div>
  </aside>

  <main>
    <div class="top">
      <h1 id="page-title">仪表盘</h1>
      <span class="status"><i class="dot" id="dot"></i><span id="stext">连接中…</span></span>
    </div>
    <section class="view on" id="view-dash">
      <div class="card guide" id="guide" style="margin-bottom:14px">
        <div class="steps">
          <div class="st"><span class="n">1</span><span>打开 <a href="https://ur.io/" target="_blank" rel="noopener">ur.io</a> 登录（用 Google 账号），点右上角头像 → ACCOUNT TOOLS → <b>Copy Auth Code</b>；还没账号先注册，推荐码 <code>5CAI7C</code>（双方有奖励）</span></div>
          <div class="st"><span class="n">2</span><span>在「账号」页选择默认账号 → 更新凭据，60 秒内粘贴授权码并提交<span class="muted">（码只能用一次）</span></span></div>
          <div class="st"><span class="n">3</span><span>装 <a href="https://apps.apple.com/us/app/shadowrocket/id932747118" target="_blank" rel="noopener">Shadowrocket</a> <span class="muted">（付费，需美区账号）</span>，扫节点二维码导入，分流规则在客户端里配</span></div>
        </div>
        <button class="x" id="guide-x">收起</button>
      </div>

      <div class="grid g3">
        <div class="card">
          <div class="hd"><span>状态</span><span class="chip" id="c-status">未运行</span></div>
          <div style="display:flex;align-items:center;gap:18px">
            <div style="min-width:0;flex:1">
              <div class="big" id="s-country">—</div>
              <div class="sub" id="s-exit">当前出口 IP</div>
              <div class="row" style="margin-top:8px">
                <label for="exit-count" class="muted">显示最近出口样本数</label>
                <select id="exit-count" aria-label="显示优选出口数"><option value="1">1</option><option value="2">2</option><option value="3">3</option><option value="4">4</option></select>
              </div>
          <div class="muted" id="s-exit-history" style="margin-top:6px">最近动态出口样本：—</div>
              <div style="display:flex;gap:22px;margin-top:14px">
                <div><div class="muted" style="font-size:11px">运行时长</div><div id="s-up" style="font-size:14px">—</div></div>
                <div><div class="muted" style="font-size:11px">端口 / PID</div><div id="s-pid" style="font-size:14px">—</div></div>
              </div>
            </div>
            <div class="orb" id="orb" title="启动 / 停止"><svg viewBox="0 0 24 24"><path d="M8 5.5v13l11-6.5z"/></svg></div>
          </div>
        </div>

        <div class="card">
          <div class="hd"><span>最近探测耗时</span></div>
          <div class="big sm" id="s-lat">—</div>
          <div class="sub">走代理请求 ipinfo，含建连</div>
        </div>

        <div class="card">
          <div class="hd"><span>主入口凭据</span><span class="chip" id="c-jwt">—</span></div>
          <div class="big sm" id="s-jwt">—</div>
          <div class="sub" id="s-account"></div>
          <button class="btn" data-accounts style="margin-top:10px">管理账号</button>
          <div class="bar"><i id="jwtbar"></i></div>
        </div>
      </div>

      <div class="grid g2">
        <div class="card">
          <div class="hd"><span>快速切换出口</span><div class="right"><span class="muted" id="seg-now">—</span></div></div>
          <div class="row" id="quick"></div>
          <div class="muted" style="margin-top:12px">点一下即切换出口，「最佳可用」交给网络自己挑当前最好用的节点；失败会自动回滚。完整列表在「地区」页。</div>
        </div>
        <div class="card">
          <div class="hd"><span>连接入口</span></div>
          <div class="kv"><span>代理端口</span><b id="s-port">—</b></div>
          <div class="kv"><span>面板地址</span><b id="s-panel">—</b></div>
          <div class="row" style="margin-top:10px">
            <button class="btn" id="copy2">复制节点地址</button>
            <button class="btn" id="goto-node">去节点页</button>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="hd"><span>实时日志</span><div class="right"><span class="muted">每 2.5 秒刷新</span></div></div>
        <pre id="logs"></pre>
      </div>
    </section>
    <section class="view" id="view-regions">
      <div class="card">
        <div class="hd"><span>订阅国家地区</span><div class="right"><span class="muted" id="region-count"></span></div></div>
        <div class="row" style="margin-bottom:12px">
          <input id="q" placeholder="搜索国家地区">
          <button class="btn" id="refresh">刷新列表</button>
          <button class="btn" data-accounts>管理账号</button>
          <span class="muted" id="sub-selection-count"></span>
        </div>
        <p class="muted">选择国家后可设置每国运行 1–8 个独立 socksproxy 会话，总数最多 8 个。每个会话有独立端口并作为单独入口导出；URnetwork 上游仍可能给不同会话分配相同或变化的出口 IP。动态 IP 历史样本不算独立节点。在列表下方为每个入口分配账号。</p>
        <div class="rlist" id="regions"></div>
        <div id="region-error" class="err"></div>
        <div class="hd"><span>入口分配</span><div class="right"><button class="btn" id="sub-reset">撤销修改</button><button class="btn p" id="sub-save" disabled>保存选择并启动</button></div></div>
        <div class="assignments" id="sub-assignments"></div>
        <div class="muted" id="sub-edit-message" role="status"></div>
      </div>
      <div class="card">
        <div class="hd"><span>多国家订阅</span></div>
        <div class="row"><button class="btn" id="sub-reload">刷新状态</button></div>
        <p id="sub-status" class="muted" style="white-space:pre-wrap"></p>
        <p class="muted">质量检测会经该节点查询出口国家和风险信息；测速只下载约 1 MB。检测不会重启节点。每次只运行一个检测，完成后刷新状态。</p>
        <div id="sub-quality" class="muted" style="white-space:pre-wrap"></div>
        <div class="field"><label for="sub-transport">连接方式</label><select id="sub-transport"><option value="wss">HTTPS 隧道（Trojan WebSocket TLS，无需公网 IP）</option><option value="direct">SOCKS5 直连（需要客户端可达的节点端口）</option></select></div>
        <div id="sub-direct" class="field"><label for="sub-host">节点直连地址（服务器 IP 或直连域名，不带端口）</label><div class="row"><input id="sub-host" placeholder="服务器公网 IP / 仅 DNS 域名 / VPN 地址"><button class="btn" id="sub-save-host">保存节点地址</button></div></div>
        <div class="field"><label>订阅服务地址（填写手机和电脑能够访问的面板地址）</label><input id="sub-base" placeholder="https://panel.example.com"></div>
        <p id="sub-host-hint" class="muted" style="white-space:pre-wrap"></p>
        <div class="field"><label>Clash Verge 订阅链接</label><input id="sub-clash" readonly><div class="row"><button class="btn" id="sub-copy-clash">复制 Clash 链接</button><button class="btn" id="sub-import-clash">导入本机 Clash Verge</button></div></div>
        <div class="field"><label>Quantumult X 节点资源链接</label><input id="sub-qx" readonly><button class="btn" id="sub-copy-qx">复制 Quantumult X 链接</button></div>
        <div class="field">
          <label>批量复制已启动节点</label>
          <div class="row"><select id="sub-copy-format" aria-label="节点复制格式"><option value="uri">Trojan 节点链接（trojan://）</option><option value="qx">Quantumult X 原生配置</option></select><button class="btn" id="sub-copy-nodes">复制全部已启动节点</button></div>
          <p class="muted">点击后直接复制全部已启动且未在切换的国家，一行一个。Quantumult X 请选原生配置，或使用上面的 QX 订阅。格式转换不会改变代理协议；目标应用需要支持对应协议和 WebSocket TLS。链接包含凭据。</p>
          <textarea id="sub-node-copy" readonly hidden aria-label="待复制的节点链接" style="width:100%;min-height:100px"></textarea>
          <p id="sub-node-message" class="muted"></p>
        </div>
        <p class="muted">Clash Verge 可选「URnetwork-自动优选」组：只在你手动切换到该组后，每天按客户端连接成功率和延迟巡检一次；主选择组默认保留各国手动入口。一个国家配置多个会启动独立 socksproxy 会话并使用不同端口，但上游分配的出口 IP 可能重复或变化。Quantumult X：设置 → 节点 → 引用，添加上面的原生节点资源。隧道模式要求允许 /proxy/ws/ 路径的 WebSocket 转发。链接包含凭据，请勿分享；SOCKS5 直连未加密。</p>
        <div id="sub-error" class="err"></div>
      </div>
    </section>

    <section class="view" id="view-node">
      <div class="grid g2">
        <div class="card">
          <div class="hd"><span>主入口</span><span class="chip" id="node-account"></span><div class="right"><button class="btn" data-accounts>管理账号</button></div></div>
          <div class="row" style="margin-bottom:10px">
            <select id="host"></select>
            <button class="btn" id="copy">复制 URI</button>
          </div>
          <div class="row" style="margin-bottom:10px">
            <button class="btn p" id="push">导入 Shadowrocket</button>
            <button class="btn" id="pushclash">导入 Clash Verge</button>
            <button class="btn" id="pushflclash">导入 FlClash</button>
          </div>
          <div class="uri" id="uri">—</div>
          <div class="err" id="err"></div>


        </div>

        <div class="card">
          <div class="hd"><span>扫码导入</span></div>
          <img id="qr" alt="节点二维码">
          <div class="muted" style="text-align:center">手机：用 Shadowrocket 扫这张图</div>
        </div>
      </div>
    </section>

    <section class="view" id="view-accounts">
      <div class="card">
        <div class="hd"><span>URnetwork 账号</span><span class="chip" id="accounts-count">—</span><div class="right"><button class="btn p" id="account-new">添加账号</button></div></div>
        <div class="muted">主入口用于仪表盘和单节点。订阅入口在「地区」页单独分配，添加账号不会切换已有连接。</div>
        <div id="account-feedback" role="status"></div>
        <div id="account-list"></div>
      </div>
      <dialog id="account-dialog" aria-labelledby="account-title">
        <form id="account-form" autocomplete="off">
          <h2 id="account-title"></h2>
          <div class="field" id="name-field"><label for="account-name">显示名称</label><input id="account-name" maxlength="32" placeholder="例如：家庭、备用"></div>
          <div id="account-access">
            <div class="field"><label for="account-method">登录方式</label><select id="account-method"><option value="code">一次性授权码</option><option value="credentials">账号密码</option><option value="token">导入 JWT / auth_state</option></select></div>
            <div class="field" id="method-code">
            <label>粘贴授权码（App → Account Tools → Copy Auth Code，1 分钟有效）</label>
            <div class="row">
              <input id="authcode" type="password" autocomplete="off" placeholder="粘贴一次性授权码，越快越好">
            </div>
            <details class="howto">
              <summary>怎么获取授权码？</summary>
              <ol>
                <li>浏览器打开 <a href="https://ur.io/" target="_blank" rel="noopener">ur.io</a> 并登录（Google 账号即可）。</li>
                <li>点右上角头像（显示你的账户名），展开账户面板。</li>
                <li>往下拉到 <b>ACCOUNT TOOLS</b>，点 <b>Copy Auth Code</b>。</li>
                <li>回到这里粘贴，60 秒内提交。码只能用一次，过期就再复制一个。</li>
              </ol>
              <img src="/help/authcode.png" alt="ACCOUNT TOOLS 里 Copy Auth Code 按钮的位置">
            </details>
          </div>
            <div id="method-credentials" hidden>
              <div class="field"><label for="uauser">邮箱或用户 ID</label><input id="uauser" autocomplete="off"></div>
              <div class="field"><label for="uapass">URnetwork 密码</label><input id="uapass" type="password" autocomplete="off"></div>
              <label class="chk"><input type="checkbox" id="remember">保存账号密码用于自动续期（服务器本地明文）</label>
            </div>
            <div class="field" id="method-token" hidden><label for="token">JWT 或完整 .auth_state 内容</label><input type="password" id="token" autocomplete="off" placeholder="粘贴凭据"></div>
          </div>
          <div class="muted" id="account-note"></div>
          <div class="err" role="alert" id="account-error"></div>
          <div class="row" style="justify-content:flex-end"><button class="btn" type="button" id="account-cancel">取消</button><button class="btn p" id="account-submit">保存账号</button></div>
        </form>
      </dialog>
    </section>
    <section class="view" id="view-settings">
      <div class="card">
        <div class="hd"><span>版本</span></div>
        <div class="kv"><span>urnetd</span><b id="ver2">—</b></div>
        <div class="kv"><span>平台</span><b id="plat">—</b></div>
        <div style="height:18px"></div>
        <div class="hd"><span>对外地址与主入口</span><div class="right"><button class="btn" data-accounts>管理账号</button></div></div>
        <div class="advbody" style="display:grid;gap:14px">
          <div class="field">
            <label>对外地址（手机 / 远端要用哪个地址）</label>
            <div class="row"><input id="pubhost" placeholder="IP / 域名 / auto"><button class="btn" id="savehost">保存</button></div>
          </div>
          <div class="field" style="border-top:1px solid var(--line);padding-top:14px">
            <label>主入口凭据文件（auth_state）</label>
            <div class="uri" id="aspath" style="font-size:11px">—</div>
            <div class="muted" style="margin-top:6px" id="ashint"></div>
            <div class="row" style="margin-top:8px"><button class="btn" id="ascopy">复制目录路径</button></div>
          </div>
          <div class="field" style="border-top:1px solid var(--line);padding-top:14px">
            <label>进程</label>
            <div class="row"><button class="btn d" id="shutdown">停止服务并退出</button></div>
            <div class="muted" style="margin-top:6px">装过开机自启的话停掉会被拉起；要彻底停先执行 urnetd uninstall</div>
          </div>
        </div>
      </div>
    </section>
  </main>
</div>

<div class="ball" id="ball"><img src="/help/volt.gif" alt="Volt"></div>
<div class="ballmenu" id="ballmenu">
  <div class="t">快捷操作</div>
  <div class="row"><span class="chip" id="bm-status">—</span><span class="muted" id="bm-region">—</span></div>
  <div class="row">
    <button class="btn p" id="bm-toggle" style="flex:1">启动</button>
    <button class="btn" id="bm-node" style="flex:1">节点</button>
  </div>
</div>
<script>
var subAccounts=Object.create(null),subLoading=0,subSaving=false;
var S=null, HOST='', REG=[], lastNodeKey='';
var SUB=null, subSelected=[], subCounts=Object.create(null), subDirty=false, subHostDirty=false;
var exitDisplayCount=3;
try{var storedExitCount=parseInt(localStorage.getItem('urnetdExitCount'),10);if(storedExitCount>=1&&storedExitCount<=4)exitDisplayCount=storedExitCount}catch(e){}
function rankedExits(list){
  return (list||[]).slice().sort(function(a,b){
    var al=Number(a.latencyMs)||Number.MAX_SAFE_INTEGER,bl=Number(b.latencyMs)||Number.MAX_SAFE_INTEGER;
    if(al!==bl) return al-bl;
    return String(b.observedAt||'').localeCompare(String(a.observedAt||''));
  });
}
function exitSummary(list){
  return rankedExits(list).slice(0,exitDisplayCount).map(function(x){
    return x.ip+(x.city?' · '+x.city:'')+(x.latencyMs?' · '+x.latencyMs+' ms':'');
  }).join('；');
}
function clearSubNodeLinks(){
  $('sub-node-copy').hidden=true;$('sub-node-copy').value='';setText('sub-node-message','');
}
async function copySubNodeText(text,count){
  if(!text) return;
  try{if(!navigator.clipboard) throw new Error('clipboard unavailable');await navigator.clipboard.writeText(text);setText('sub-node-message','已复制全部 '+count+' 个已启动节点')}
  catch(e){var box=$('sub-node-copy');box.hidden=false;box.value=text;box.focus();box.select();setText('sub-node-message','请手动复制已选中的内容')}
}
function updateSubLinks(){
  if(!SUB) return;
  var tunnel=$('sub-transport').value==='wss';
  $('sub-copy-format').options[0].textContent=tunnel?'Trojan 节点链接（trojan://）':'SOCKS5 节点链接（socks5://）';
  $('sub-direct').style.display=tunnel?'none':'';
  try{
    var base=new URL($('sub-base').value);
    if(!/^https?:$/.test(base.protocol)||base.username||base.password||base.search||base.hash||base.pathname!=='/') throw new Error('订阅服务地址应为 http(s)://域名:端口，不含路径');
    if(tunnel){
      if(base.protocol!=='https:') throw new Error('HTTPS 隧道模式需要 https:// 订阅服务地址和有效证书');
      setText('sub-host-hint','节点通过 '+base.host+' 的 HTTPS WebSocket 入口连接，各国家 SOCKS5 端口只需服务器内部可达。反向代理或 Cloudflare Tunnel 必须把 /proxy/ws/ 转发到本面板，并允许 WebSocket。服务器出口已验证仍需客户端测试。');
      ['clash','qx'].forEach(function(f){var u=new URL(SUB[f+'Path'],base.origin);u.searchParams.set('transport','wss');u.searchParams.set('base',base.origin);$('sub-'+f).value=u.href});
      setText('sub-error','');return;
    }
    var host=$('sub-host').value.trim();
    if(!host || host==='auto' || /[\s/?#@,]/.test(host)) throw new Error('请填写不带协议、端口和路径的节点 IP 或直连域名');
    var parsed=new URL('http://'+(host.indexOf(':')>=0?'['+host+']':host));
    if(parsed.port || parsed.pathname!=='/') throw new Error('节点地址不能带端口或路径');
    var hints=['客户端需要直连 TCP 端口：'+SUB.nodes.map(function(n){return n.port}).join('、')+'。请确认 Docker 端口映射、服务器防火墙和云安全组均已放行。'];
    if(host===base.hostname.replace(/^\[|\]$/g,'')) hints.push('节点与面板使用同一域名：如果面板经过 Cloudflare 橙云或 Tunnel，普通网页代理无法转发 SOCKS5；请使用服务器公网 IP 或仅 DNS 的独立节点域名。');
    if(host.indexOf(':')>=0) hints.push('这是 IPv6 地址，手机当前网络必须能够访问 IPv6。');
    if(host==='localhost'||host==='::1'||/^127\./.test(host)) hints.push('这是回环地址，手机会连接手机自身；远程客户端无法使用。');
    if(/^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)/.test(host)) hints.push('这是内网地址，手机需要处于可访问该地址的局域网或 VPN；Docker 容器地址不能直接作为公网入口。');
    if(SUB.bindHost==='127.0.0.1'||SUB.bindHost==='::1') hints.push('代理只监听服务器回环地址，外部客户端无法直接连接。');
    setText('sub-host-hint',hints.join('\n'));
    ['clash','qx'].forEach(function(f){var u=new URL(SUB[f+'Path'],base.origin);u.searchParams.set('host',host);$('sub-'+f).value=u.href});
    setText('sub-error','');
  }catch(e){$('sub-clash').value='';$('sub-qx').value='';setText('sub-error',e.message)}
}
async function loadSubscriptions(){
  if(subSaving)return;
  var seq=++subLoading;
  try{
    var data=await get('/api/subscriptions');if(seq!==subLoading||subSaving)return;
    if(!Array.isArray(data.accounts)) throw new Error('请刷新页面，面板版本不匹配');
    SUB=data;
    if(!subDirty)resetAssignments();
    paintRegions();
    if(!$('sub-base').value) $('sub-base').value=location.origin;
    if(!subHostDirty) $('sub-host').value=SUB.nodeHost||'';
    setText('sub-status',SUB.nodes.map(function(n){var hist=n.exitHistory||[],at=n.exitVerifiedAt?new Date(n.exitVerifiedAt).toLocaleTimeString():'';return (n.label||n.country)+' · '+n.accountName+' · 端口 '+n.port+' · '+(n.busy?'切换中':!n.running?'未运行':!n.ready?'SOCKS 尚未就绪':n.probeError?'出口探测失败':n.exitIP?'出口已验证':'等待出口验证')+(n.exitIP?' · '+(n.probeError?'上次验证 ':'出口 ')+n.exitIP+(at?' · '+at:''):'')+(hist.length?' · 动态样本（按最近探测延迟排序） '+exitSummary(hist):'')+(n.latencyMs?' · 最近探测 '+n.latencyMs+' ms':'')+(n.error?' · '+n.error:'')+(n.probeError?' · '+n.probeError:'')}).join('\n')||'尚未选择订阅国家');
     var qualityNodes=SUB.nodes.slice().sort(function(a,b){var ar=typeof a.qualityRank==='number'?a.qualityRank:-1,br=typeof b.qualityRank==='number'?b.qualityRank:-1;return br-ar||Number(a.port)-Number(b.port)});
     setHTML('sub-quality',qualityNodes.map(function(n){var q=n.quality||{},match=q.countryMatch===true?'国家匹配':q.countryMatch===false?'国家不匹配':'国家未核验',risk=q.riskScore!=null?'风险分 '+q.riskScore:'风险未知',res=q.residential===true?'住宅属性':q.residential===false?'非住宅属性':'住宅属性未知',qat=n.qualityAt?' · 检测 '+new Date(n.qualityAt).toLocaleString():'';return '<div style="margin:6px 0">'+esc(n.label||n.country)+' · '+esc(n.accountName)+' · 排名 '+(typeof n.qualityRank==='number'&&n.qualityRank>=0?n.qualityRank:'未评分')+'：'+esc(n.qualityBusy?'质量检测中…':n.qualityError?'质量检测失败：'+n.qualityError:(q.ip?'出口 '+q.ip+' · '+(q.country||'未知国家')+' · '+match+' · '+risk+' · '+res+qat:'未做质量检测'))+'；'+esc(n.speedBusy?'测速中…':n.speedError?'测速失败：'+n.speedError:(n.speedMbps?'测速 '+n.speedMbps+' Mbps'+(n.speedAt?' · '+new Date(n.speedAt).toLocaleString():''):'未测速'))+' <button class="btn" data-probe="quality" data-port="'+esc(n.port)+'">质量检测</button> <button class="btn" data-probe="speed" data-port="'+esc(n.port)+'">测速</button></div>'}).join('')||'尚未选择订阅国家');
    updateSubLinks();
  }catch(e){setText('sub-error',e.message)}
}
function $(id){return document.getElementById(id)}
function setText(id,v){var e=$(id); if(e) e.textContent=v}
function setHTML(id,v){var e=$(id); if(e) e.innerHTML=v}
async function parseResponse(r){
  if(r.status===401){location.href='/login';throw new Error('401')}
  var data=await r.json().catch(function(){return {}});
  if(!r.ok||(data&&data.error)) throw new Error((data&&data.error)||('服务器返回 HTTP '+r.status));
  return data;
}
async function get(u){return parseResponse(await fetch(u))}
async function post(u,b){return parseResponse(await fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})}))}
function fmtUp(s){if(s==null||s<0) return '—'; var h=Math.floor(s/3600),m=Math.floor(s%3600/60); return (h?h+'h ':'')+m+'m'}
function esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;')}

var TITLES={dash:'仪表盘',regions:'地区',node:'节点',accounts:'账号',settings:'设置'};
function showView(v){
  var i, vs=document.querySelectorAll('.view');
  for(i=0;i<vs.length;i++) vs[i].classList.remove('on');
  var t=$('view-'+v); if(t) t.classList.add('on');
  var ns=document.querySelectorAll('.nav');
  for(i=0;i<ns.length;i++) ns[i].classList.toggle('on', ns[i].getAttribute('data-view')===v);
  setText('page-title', TITLES[v]||'仪表盘');
  try{ localStorage.setItem('urnetdView', v); }catch(e){}
  if(v==='node'){ lastNodeKey=''; paintNode(); }
  if(v==='regions'){ loadSubscriptions(); }
  if(v==='accounts'){ loadAccounts(); }
  if(v==='dash'){ paintQuick(); }
}

var QUICK=['Japan','United States','Singapore','Germany'];
function paintQuick(){
  if(!S) return;
  var html='', i, c;
  if(S.bestSupported!==false){
    html+='<button class="btn '+(S.best?'p':'')+'" data-c="__best__" title="让网络自己挑当前最好用的出口">🏆 最佳可用</button>';
  }
  for(i=0;i<QUICK.length;i++){
    c=QUICK[i];
    html+='<button class="btn '+((!S.best&&c===S.country)?'p':'')+'" data-c="'+esc(c)+'">'+esc(c)+'</button>';
  }
  setHTML('quick', html);
  setText('seg-now', S.country?('当前 '+S.country):'—');
}

function paint(){
  if(!S) return;
  var d=$('dot'), t=$('stext');
  var online=S.running&&S.ready;
  var statusText=S.busy?'切换中':(S.lastErr&&!S.running?'异常':(online?'运行中':(S.running?'启动中':'已停止')));
  var statusClass=S.busy||(!online&&S.running)?'warn':(S.lastErr&&!S.running?'err':(online?'ok':'bad'));
  if(d){ d.className='dot'+(statusClass==='warn'?' busy':(statusClass==='err'?' err':(online?' on':''))); }
  setText('stext', statusText);
  var cs=$('c-status');
  if(cs){ cs.className='chip '+statusClass; cs.textContent=statusText; }
  setText('s-country', S.country||'—');
  setText('s-exit', S.exitIp?((S.probeErr?'上次验证出口 ':'当前出口 ')+S.exitIp+(S.exitCity?' · '+S.exitCity:'')+(S.exitVerifiedAt?' · '+new Date(S.exitVerifiedAt).toLocaleTimeString():'')):'还没有探测到出口');
  var history=S.exitHistory||[];
  if($('exit-count') && document.activeElement!==$('exit-count')) $('exit-count').value=String(exitDisplayCount);
  setText('s-exit-history', history.length
    ? '动态出口样本（默认每天更新，按探测延迟排序；不是独立节点）：'+exitSummary(history)
    : '动态出口样本：等待首次探测。IP 可能随上游变化。');
  setText('s-up', S.uptimeSec!=null?fmtUp(S.uptimeSec):'—');
  setText('s-pid', (S.port||'—')+' / '+(S.pid||'—'));
  setText('s-lat', S.probeErr?'失败':(S.latencyMs?S.latencyMs+' ms':'—'));
  setText('s-jwt', S.jwtDays>=0?S.jwtDays+' 天':'未知');
  setText('s-panel', location.origin);
  setText('s-account',S.accountName);setText('node-account',S.accountName);setText('s-port','SOCKS5 · '+S.port);
  var cj=$('c-jwt');
  if(cj){ cj.className='chip '+(S.jwtDays<0?'':(S.jwtDays<7?'warn':'ok')); cj.textContent=S.jwtDays<0?'未知':(S.jwtDays<7?'即将过期':'有效'); }
  var b=$('jwtbar'); if(b){ var p=Math.max(0,Math.min(100,Math.round((S.jwtDays/30)*100))); b.style.width=(S.jwtDays<0?0:p)+'%'; }
  var orb=$('orb'); if(orb){ orb.classList.toggle('on', !!online); }
  setText('err', S.lastErr||'');
  var push=$('push'); if(push){ push.style.display=(S.canPush===false)?'none':'inline-block'; }
  paintQuick();
  buildHosts(); paintRegions(); paintNode();
  var bm=$('bm-status'); if(bm){ bm.className='chip '+statusClass; bm.textContent=statusText; }
  setText('bm-region', S.country||'');
  var toggle=$('bm-toggle'); if(toggle){ toggle.textContent=S.running?'停止':'启动'; toggle.disabled=!!S.busy; }
  setText('region-count', S.regionCount?('共 '+S.regionCount+' 个地区'):'');
  paintAuth();
  setText('ver', S.version?('v'+S.version):'—');
  setText('ver2', S.version?('v'+S.version):'—');
  setText('plat', S.platform||'—');
}
function buildHosts(){
  if(!S.addrs) return;
  var sel=$('host'); if(!sel) return;
  var list=S.addrs.slice();
  if(S.nodeHost && list.indexOf(S.nodeHost)<0) list.unshift(S.nodeHost);
  if(!HOST) HOST=S.nodeHost||S.primary||list[0];
  if(list.indexOf(HOST)<0) list.unshift(HOST);
  var want=list.join(',');
  if(sel.getAttribute('data-list')!==want){
    sel.innerHTML='';
    for(var i=0;i<list.length;i++){
      var a=list[i], o=document.createElement('option');
      o.value=a;
      o.textContent=a+(a===S.nodeHost?'（对外地址）':(a===S.primary?'（主网卡）':''));
      sel.appendChild(o);
    }
    sel.setAttribute('data-list',want);
  }
  sel.value=HOST;
  var ph=$('pubhost'); if(ph && document.activeElement!==ph) ph.value=S.publicHost||'';
}

async function paintNode(){
  if(!S) return;
  var key=(S.country||'')+'|'+HOST;
  if(key===lastNodeKey) return;
  lastNodeKey=key;
  try{
    var r=await get('/api/node?host='+encodeURIComponent(HOST));
    setText('uri', r.uri);
    var q=$('qr');
    if(q){ q.src='/api/qr?host='+encodeURIComponent(HOST)+'&t='+Date.now(); q.style.display='block'; }
  }catch(e){}
}

function paintRegions(){
  var box=$('regions'); if(!box) return;
  var q=($('q')&&$('q').value||'').toLowerCase();
  var html='';
  var regions=REG.slice();
  subSelected.forEach(function(c){if(!regions.some(function(r){return r.name===c})) regions.push({name:c,count:'暂不可用'})});
  for(var i=0;i<regions.length;i++){
    var r=regions[i];
    if(q && r.name.toLowerCase().indexOf(q)<0) continue;
    var selected=subSelected.indexOf(r.name)>=0;
    html+='<div class="ritem'+(selected?' on':'')+'"><input id="region-'+i+'" type="checkbox" data-country="'+esc(r.name)+'" '+(selected?'checked':'')+'><label for="region-'+i+'">'+esc(r.name)+'</label><b>'+esc(r.count)+'</b>'+(selected?'<select data-count-country="'+esc(r.name)+'" aria-label="'+esc(r.name)+' 节点数">'+[1,2,3,4,5,6,7,8].map(function(n){return '<option value="'+n+'" '+((subCounts[r.name]||1)===n?'selected':'')+'>'+n+' 个节点</option>'}).join('')+'</select>':'')+'</div>';
  }
  html=html||'<div class="muted" style="padding:10px">没有匹配的地区</div>';
  if(box.dataset.rendered!==html){
    var active=document.activeElement,country=box.contains(active)?active.getAttribute('data-country'):null,countCountry=box.contains(active)?active.getAttribute('data-count-country'):null;
    box.innerHTML=html;box.dataset.rendered=html;
    if(country) Array.from(box.querySelectorAll('input[data-country]')).some(function(input){if(input.getAttribute('data-country')===country){input.focus({preventScroll:true});return true}return false});
    else if(countCountry) Array.from(box.querySelectorAll('select[data-count-country]')).some(function(select){if(select.getAttribute('data-count-country')===countCountry){select.focus({preventScroll:true});return true}return false});
  }
  paintAssignments();
  var total=subSelected.reduce(function(sum,c){return sum+(subCounts[c]||1)},0);setText('sub-selection-count','已选 '+subSelected.length+' 个国家 · '+total+' / '+((SUB&&SUB.maxNodes)||8)+' 个节点'+(subDirty?' · 未保存':''));
}

async function loadRegions(force){
  setText('region-error','');
  try{
    var regions=await get('/api/regions'+(force?'?refresh=1':''));
    if(!Array.isArray(regions)) throw new Error('服务器返回的地区列表格式无效');
    REG=regions;paintRegions();
  }catch(e){
    setText('region-error',REG.length?'地区列表刷新失败，当前保留上次数据：'+e.message:'地区列表加载失败：'+e.message);
    paintRegions();
  }
}

async function poll(){
  try{ S=await get('/api/state'); paint(); }
  catch(e){ setText('stext','后端无响应'); }
}

var lock=false;
async function switchTo(name){
  if(lock) return;
  lock=true;
  setText('stext','切换到 '+name+'…');
  try{ await post('/api/switch',{country:name}); }catch(e){}
  setTimeout(function(){lock=false},2000);
}

async function logs(){
  try{
    var L=await get('/api/logs?tail=120');
    var el=$('logs'); if(!el) return;
    var bottom=(el.scrollTop+el.clientHeight>=el.scrollHeight-24);
    el.textContent=(L||[]).join('\n');
    if(bottom) el.scrollTop=el.scrollHeight;
  }catch(e){}
}

var accounts=[],editing=null,accountSaving=false,accountRequestNo=0;
function accountStatus(a){return ({valid:'未过期',expired:'已过期',missing:'未登录',invalid:'凭据异常'})[a.status]||'未知'}
function renderAccounts(){
  setText('accounts-count',accounts.length+' 个');
  setHTML('account-list',accounts.map(function(a,i){
    function action(k,t,style){return '<button class="btn '+(style||'')+'" data-action="'+k+'" data-index="'+i+'" '+(accountSaving?'disabled':'')+'>'+t+'</button>'}
    var status=a.status==='valid'?'ok':a.status==='missing'?'':'bad';
    return '<div class="account-row"><div><div class="row"><strong>'+esc(a.name)+'</strong>'+
      (a.primary?'<span class="chip">主入口</span>':'')+(a.id===''?'<span class="chip">默认</span>':'')+
      '<span class="chip '+status+'">'+accountStatus(a)+'</span></div><div class="muted">'+
      (a.network?esc(a.network)+' · ':'')+(a.expiresAt?new Date(a.expiresAt).toLocaleString()+' 到期 · ':'')+
      (a.remember?'自动续期已开启':'手动续期')+'</div><div class="muted">订阅：'+esc(a.nodes.join('、')||'未绑定')+'</div></div>'+
      '<div class="row">'+(a.primary||a.status!=='valid'?'':action('primary','设为主入口'))+action('update',a.status==='missing'?'登录':'更新凭据')+action('rename','改名')+
      (a.remember?action('forget','关闭续期'):'')+(a.id&&!a.primary&&!a.nodes.length?action('delete','删除','d'):'')+'</div></div>'
  }).join(''));
}
async function loadAccounts(){
  var seq=++accountRequestNo;
  try{var r=await get('/api/accounts');if(seq!==accountRequestNo)return;accounts=r.accounts;renderAccounts()}
  catch(e){setText('account-feedback',e.message)}
}
function showMethod(){
  ['code','token','credentials'].forEach(function(m){$('method-'+m).hidden=$('account-method').value!==m});
}
function openAccount(action,a){
  if(accountSaving)return;
  editing={action:action,id:a?a.id:''};
  $('account-form').reset();showMethod();
  $('name-field').hidden=action!=='create'&&action!=='rename';
  $('account-access').hidden=action!=='update'&&action!=='create';
  $('account-name').value=a?a.name:'';
  var label={create:'添加账号',update:'更新凭据',rename:'修改名称',primary:'设为主入口',forget:'关闭自动续期',delete:'删除账号'}[action];
  setText('account-title',label+(a?' · '+a.name:''));
  setText('account-note',{
    create:'添加后可在「地区」页分配给节点，或手动设为主入口。',
    update:'新凭据生效时会重启绑定的入口。授权码、JWT 或未勾选保存的密码登录会清除旧的续期信息。',
    rename:'只更改面板中的名称，不影响连接或订阅。',
    primary:'运行中的主入口将短暂断开，其他订阅入口继续使用原账号。',
    forget:'删除已保存的账号密码，现有凭据到期前仍可继续使用。',
    delete:'将删除此账号的本地凭据、凭据备份及保存的密码，无法撤销。'
  }[action]);
  setText('account-error','');setText('account-submit',label);
  $('account-submit').className='btn '+(action==='delete'?'d':'p');
  $('account-dialog').showModal();
}
on('account-new','click',function(){openAccount('create')});
on('account-list','click',function(e){
  var b=e.target.closest('button[data-action]');if(b)openAccount(b.dataset.action,accounts[Number(b.dataset.index)])
});
on('account-method','change',showMethod);
on('account-cancel','click',function(){$('account-dialog').close()});
on('account-dialog','cancel',function(e){if(accountSaving)e.preventDefault()});
on('account-dialog','close',function(){$('account-form').reset(); editing=null});
on('account-form','submit',async function(e){
  e.preventDefault();if(accountSaving||!editing)return;
  var body=Object.assign({},editing),action=body.action,submit=$('account-submit'),label=submit.textContent;
  try{
    if(action==='rename'||action==='create'){
      body.name=$('account-name').value.trim();if(!body.name)throw new Error('请输入账号名称');
    }
    if(action==='create'||action==='update'){
      switch($('account-method').value){
      case 'code':body.code=$('authcode').value.trim();if(!body.code)throw new Error('请粘贴授权码');break;
      case 'token':body.token=$('token').value.trim();if(!body.token)throw new Error('请粘贴凭据');break;
      case 'credentials':body.userAuth=$('uauser').value.trim();body.password=$('uapass').value;body.remember=$('remember').checked;
        if(!body.userAuth||!body.password)throw new Error('请填写账号和密码');break;
      }
    }
    accountSaving=submit.disabled=$('account-cancel').disabled=true;
    setText('account-error','');submit.textContent='处理中…';
    await post('/api/accounts'+(!body.id&&action!=='create'?'?default=1':''),body);
    $('account-dialog').close();
    setText('account-feedback',({create:'已添加账号，可前往「地区」分配入口。',update:'凭据已保存，请查看绑定入口的运行状态。',primary:'已切换主入口账号。',delete:'账号已删除。',rename:'账号名称已更新。',forget:'已关闭自动续期。'})[action]);
    if(['create','update','primary','delete'].includes(action)) loadRegions(true);
    poll();loadAccounts();
  }catch(err){setText('account-error',err.message)}
  finally{accountSaving=submit.disabled=$('account-cancel').disabled=false;submit.textContent=label}
});
document.querySelectorAll('[data-accounts]').forEach(function(b){b.addEventListener('click',function(){showView('accounts')})});
function defaultAssignment(){
  var available=(SUB.accounts||[]).filter(function(a){return a.status==='valid'});
  return (available.find(function(a){return a.primary})||available[0]||{id:''}).id;
}
function resetAssignments(){
  subCounts=Object.create(null);subAccounts=Object.create(null);
  SUB.nodes.forEach(function(n){
    var c=n.country,i=(n.slot||1)-1;
    if(!subAccounts[c])subAccounts[c]=[];
    subAccounts[c][i]=n.accountId||'';subCounts[c]=(subCounts[c]||0)+1;
  });
  subSelected=Object.keys(subCounts);subDirty=false;
}
function paintAssignments(){
  if(!SUB)return;
  var html='',valid=true;
  subSelected.forEach(function(c){
    var ids=subAccounts[c]||(subAccounts[c]=[]);
    for(var i=0;i<subCounts[c];i++){
      if(ids[i]==null)ids[i]=defaultAssignment();
      var id=ids[i],name=c+(i?'-'+(i+1):''),found=false;
      var old=SUB.nodes.find(function(n){return n.country===c&&(n.slot||1)===i+1});
      var options=SUB.accounts.map(function(a){
        var selected=a.id===id,disabled=a.status!=='valid'&&(!old||old.accountId!==a.id);
        if(selected){found=true;if(disabled)valid=false}
        return '<option value="'+esc(a.id)+'"'+(selected?' selected':'')+(disabled?' disabled':'')+'>'+esc(a.name)+(a.status==='valid'?'':' · '+accountStatus(a))+'</option>'
      }).join('');
      if(!found){valid=false;options='<option disabled selected>请重新选择账号</option>'+options}
      html+='<label><span>'+esc(name)+'</span><select aria-label="'+esc(name)+' 账号" data-country="'+esc(c)+'" data-slot="'+i+'">'+options+'</select></label>';
    }
  });
  var box=$('sub-assignments');
  if(box.dataset.rendered!==html){box.innerHTML=html||'<span class="muted">勾选国家后，在这里逐个指定账号。</span>';box.dataset.rendered=html}
  $('sub-save').disabled=subSaving||!valid;
  $('sub-reset').disabled=subSaving||!subDirty;
  if(!valid)setText('sub-edit-message','有入口尚未选择有效账号，请先登录或更换账号。');
  else if(subDirty&&!subSaving&&box.dataset.dirty!=='1')setText('sub-edit-message','尚未保存。更换账号会短暂中断对应入口，未改动的入口不受影响。');
  box.dataset.dirty=subDirty&&valid?'1':'';
}
on('sub-assignments','change',function(e){
  var sel=e.target;if(!sel.matches('select[data-slot]'))return;
  subAccounts[sel.dataset.country][Number(sel.dataset.slot)]=sel.value;subDirty=true;clearSubNodeLinks();paintRegions();
});
on('sub-reset','click',function(){resetAssignments();setText('sub-edit-message','');paintRegions()});
function bindPush(id, endpoint, label, confirmText){
  var b=$(id); if(!b) return;
  b.addEventListener('click',async function(){
    if(confirmText && !confirm(confirmText)) return;
    b.disabled=true; b.textContent='发送中…';
    try{
      var r=await post(endpoint+'?host='+encodeURIComponent(HOST));
      if(r.ok){ b.textContent='已发送，去弹窗确认'; setText('err','订阅地址: '+r.subUrl); }
      else { b.textContent='导入失败'; setText('err', (r.error||'open 失败')); }
    }catch(e){ b.textContent='导入失败'; }
    setTimeout(function(){b.textContent=label;b.disabled=false},2500);
  });
}

function on(id, ev, fn){ var e=$(id); if(e) e.addEventListener(ev, fn); }

on('sub-host','input',function(){subHostDirty=true;clearSubNodeLinks();updateSubLinks()});
on('sub-transport','change',function(){try{localStorage.setItem('urnetdSubTransport',this.value)}catch(e){}clearSubNodeLinks();updateSubLinks()});
on('sub-save-host','click',async function(){
  var b=this;b.disabled=true;
  try{
    updateSubLinks();if(!$('sub-qx').value) return;
    var host=$('sub-host').value.trim(),r=await post('/api/host',{host:host});
    if(r.error) throw new Error(r.error);
    if(r.effective!==host) throw new Error('保存的地址未生效：请检查服务器 URNET_PUBLIC_HOST 环境变量是否覆盖了面板设置');
    subHostDirty=false;HOST='';lastNodeKey='';await poll();await loadSubscriptions();setText('sub-error','节点地址已保存，请在客户端更新订阅');
  }catch(e){setText('sub-error',e.message)}finally{b.disabled=false}
});
on('sub-base','input',function(){clearSubNodeLinks();updateSubLinks()});
on('sub-reload','click',loadSubscriptions);
on('sub-quality','click',async function(e){
  var b=e.target.closest('button[data-probe]'); if(!b) return;
  b.disabled=true; setText('sub-error','');
  try { var r=await post('/api/subscription-probe',{port:Number(b.getAttribute('data-port')),kind:b.getAttribute('data-probe')}); if(r.error) throw new Error(r.error); setText('sub-error','检测已开始，完成后会显示结果'); }
  catch(err){setText('sub-error',err.message)} finally {setTimeout(function(){b.disabled=false},1200)}
});
on('sub-save','click',async function(){
  if(!SUB||subSaving)return;
  var saved=subSelected.map(function(country){return {country:country,count:subCounts[country],accountIds:subAccounts[country].slice(0,subCounts[country])}});
  var affected=SUB.nodes.filter(function(n){var t=saved.find(function(c){return c.country===n.country});return !t||t.accountIds[(n.slot||1)-1]!==n.accountId});
  if(affected.length&&!confirm('以下入口将停止或切换账号，现有连接会断开：'+affected.map(function(n){return n.label}).join('、')+'。继续保存？'))return;
  clearSubNodeLinks();subLoading++;subSaving=true;this.disabled=true;
  $('regions').inert=$('sub-assignments').inert=true;$('sub-reset').disabled=true;
  setText('sub-edit-message','保存中…');
  var success=false;
  try{await post('/api/subscriptions',{nodes:saved});subDirty=false;success=true}
  catch(e){setText('sub-edit-message',e.message)}
  finally{subSaving=false;$('regions').inert=$('sub-assignments').inert=false;this.disabled=false;$('sub-reset').disabled=!subDirty}
  if(success){setText('sub-edit-message','入口分配已保存，启动状态见下方。');await loadSubscriptions()}
});
async function copySubscription(format){
  var input=$('sub-'+format);if(!input.value) return;
  try{if(!navigator.clipboard) throw new Error('clipboard unavailable');await navigator.clipboard.writeText(input.value);setText('sub-error','链接已复制')}
  catch(e){input.focus();input.select();setText('sub-error','请复制已选中的链接（HTTP 页面可能不允许自动复制）')}
}
on('sub-copy-clash','click',function(){copySubscription('clash')});
on('sub-copy-qx','click',function(){copySubscription('qx')});
on('sub-copy-nodes','click',async function(){
  var b=this,kind=$('sub-copy-format').value;b.disabled=true;clearSubNodeLinks();
  try{
    if(!SUB) await loadSubscriptions();
    updateSubLinks();if(!$('sub-qx').value) return;
    var url=new URL($('sub-qx').value),params=new URLSearchParams(url.search);
    var r=await get('/api/subscription-links?'+params.toString());if(r.error) throw new Error(r.error);
    if(!Array.isArray(r.nodes)) throw new Error('无法获取节点链接，请检查连接地址和服务器版本');
    if(!r.nodes.length){setText('sub-node-message','暂无已启动节点，请先保存国家并等待启动完成。');return}
    if(r.nodes.some(function(n){return typeof n[kind]!=='string'||!n[kind].trim()})) throw new Error('服务器未返回完整节点配置，请更新服务器版本后重试');
    await copySubNodeText(r.nodes.map(function(n){return n[kind]}).join('\n'),r.nodes.length);
  }catch(e){setText('sub-node-message',e.message)}finally{b.disabled=false}
});
on('sub-copy-format','change',clearSubNodeLinks);
on('sub-import-clash','click',function(){if($('sub-clash').value) location.href='clash://install-config?url='+encodeURIComponent($('sub-clash').value)+'&name=URnetwork'});
setInterval(function(){if($('view-regions').classList.contains('on')) loadSubscriptions()},5000);
setInterval(function(){if($('view-accounts').classList.contains('on')&&!accountSaving&&!$('account-dialog').open)loadAccounts()},30000);

on('regions','change',function(e){
  var input=e.target;if(!input.matches('input[data-country]')) return;
  if(!SUB||subSaving){input.checked=!input.checked;return}
  var country=input.getAttribute('data-country'),i=subSelected.indexOf(country);
  if(input.checked&&i<0){
    var maxCountries=(SUB&&SUB.maxCountries)||8,maxNodes=(SUB&&SUB.maxNodes)||8;
    var currentTotal=subSelected.reduce(function(sum,c){return sum+(subCounts[c]||1)},0);
    if(subSelected.length>=maxCountries){input.checked=false;setText('sub-edit-message','选择的国家太多');return}
    if(currentTotal+1>maxNodes){input.checked=false;setText('sub-edit-message','所有国家合计最多 '+maxNodes);return}
    subSelected.push(country);subCounts[country]=subCounts[country]||1
  }
  else if(!input.checked&&i>=0){subSelected.splice(i,1);delete subCounts[country];delete subAccounts[country]}
  subDirty=true;clearSubNodeLinks();paintRegions();
});
on('regions','change',function(e){
  var select=e.target;if(!select.matches('select[data-count-country]')) return;
  var country=select.getAttribute('data-count-country'),count=parseInt(select.value,10);
  var other=subSelected.reduce(function(sum,c){return sum+(c===country?0:(subCounts[c]||1))},0);
  if(other+count>((SUB&&SUB.maxNodes)||8)){setText('sub-edit-message','所有国家合计最多 '+((SUB&&SUB.maxNodes)||8));select.value=String(subCounts[country]||1);return}
  subCounts[country]=count;subDirty=true;clearSubNodeLinks();paintRegions();
});
on('quick','click',function(e){
  var b=e.target.closest('button');
  if(b && b.getAttribute('data-c')) switchTo(b.getAttribute('data-c'));
});
on('q','input',paintRegions);
on('exit-count','change',function(){
  var count=parseInt(this.value,10);
  if(count<1||count>4) return;
  exitDisplayCount=count;
  try{localStorage.setItem('urnetdExitCount',String(count))}catch(e){}
  paint();
});
on('refresh','click',function(){loadRegions(true)});
on('host','change',function(){HOST=this.value;lastNodeKey='';paintNode()});
on('copy','click',function(){ copyText($('uri').textContent, this, '复制 URI'); });
on('copy2','click',function(){ copyText($('uri').textContent, this, '复制节点地址'); });
function copyText(t, btn, label){
  if(!t) return;
  if(navigator.clipboard) navigator.clipboard.writeText(t);
  btn.textContent='已复制';
  setTimeout(function(){btn.textContent=label},1200);
}
on('goto-node','click',function(){ showView('node'); });
function paintAuth(){
  if(!S) return;
  setText('aspath', S.authState||'—');
  var local = S.authLocal||'';
  if(S.accountId){setText('ashint','当前主入口：'+S.accountName+' · 使用独立凭据。');return}
  var usingLocal = local && S.authState===local;
  setText('ashint', usingLocal
    ? '正在用这个目录里的副本。'
    : '如果代理一直起不来，多半是系统不让读这个文件（跨 App 容器权限）。把 .auth_state 复制到 ' + local + ' 再重启 App 即可。');
}
on('ascopy','click',function(){
  if(!S) return;
  var p = S.authState||S.authLocal||'';
  var i = Math.max(p.lastIndexOf('/'),p.lastIndexOf('\\'));
  var dir = i>0 ? p.slice(0,i) : p;
  copyText(dir, this, '复制目录路径');
});
on('orb','click',async function(){
  if(!S||S.busy) return;
  if(S.running) await fetch('/api/stop',{method:'POST'});
  else await fetch('/api/start',{method:'POST'});
  poll();
});
on('stop','click',async function(){ await fetch('/api/stop',{method:'POST'}); poll(); });
on('start','click',async function(){ await fetch('/api/start',{method:'POST'}); poll(); });
on('logout','click',async function(){ try{ await fetch('/api/logout',{method:'POST'}); }catch(e){} location.href='/login'; });
on('refchip','click',function(){
  var b=this; if(navigator.clipboard) navigator.clipboard.writeText('5CAI7C');
  b.textContent='已复制 5CAI7C';
  setTimeout(function(){b.textContent='推荐码 5CAI7C'},1400);
});
on('guide-x','click',function(){ $('guide').style.display='none'; try{localStorage.setItem('urnetdGuide','0')}catch(e){} });
on('savehost','click',async function(){
  var b=this, old='保存';
  b.textContent='保存中…';
  try{
    var r=await post('/api/host',{host:$('pubhost').value.trim()});
    if(r.error){ setText('err', r.error); b.textContent='失败'; }
    else { b.textContent='已保存'; HOST=''; lastNodeKey=''; poll(); }
  }catch(e){ b.textContent='失败'; }
  setTimeout(function(){b.textContent=old},1400);
});
on('shutdown','click',async function(){
  if(!confirm('停止代理并退出 urnetd？之后需要重新打开 app 才会恢复。')) return;
  try{ await fetch('/api/shutdown',{method:'POST'}); }catch(e){}
  document.body.innerHTML='<div style="padding:80px 20px;text-align:center;color:#8b8e95;font-size:14px">服务已停止，可以关闭这个页面了。<br><span style="font-size:12px">重新打开控制台：双击 URnetwork Console.app</span></div>';
});
bindPush('push','/api/push','导入 Shadowrocket','');
bindPush('pushclash','/api/push-clash','导入 Clash Verge','会把「URnetwork」订阅加进 Clash Verge 并切换为当前配置。\n原配置不会被删除，之后可以切回去。继续？');
bindPush('pushflclash','/api/push-flclash','导入 FlClash','会把「URnetwork」订阅加进 FlClash 并切换为当前配置。\n原配置不会被删除，之后可以切回去。继续？');

var navs=document.querySelectorAll('.nav');
for(var i=0;i<navs.length;i++){
  navs[i].addEventListener('click',function(){ showView(this.getAttribute('data-view')); });
}

(function(){
  var ball=$('ball'), menu=$('ballmenu');
  if(!ball||!menu) return;
  var pos=null;
  try{ pos=JSON.parse(localStorage.getItem('urnetdBallPos')||'null'); }catch(e){}
  if(pos && typeof pos.r==='number' && typeof pos.b==='number'){
    ball.style.right=pos.r+'px'; ball.style.bottom=pos.b+'px';
    menu.style.right=(pos.r+2)+'px'; menu.style.bottom=(pos.b+90)+'px';
  }
  var dragging=false, moved=false, sx=0, sy=0, sr=0, sb=0;
  ball.addEventListener('pointerdown',function(e){
    dragging=true; moved=false;
    sx=e.clientX; sy=e.clientY;
    sr=parseInt(getComputedStyle(ball).right,10)||24;
    sb=parseInt(getComputedStyle(ball).bottom,10)||24;
    ball.setPointerCapture(e.pointerId);
  });
  ball.addEventListener('pointermove',function(e){
    if(!dragging) return;
    var dx=sx-e.clientX, dy=sy-e.clientY;
    if(Math.abs(dx)>6||Math.abs(dy)>6) moved=true;
    if(!moved) return;
    var r=Math.max(8,Math.min(window.innerWidth-90, sr+dx));
    var b=Math.max(8,Math.min(window.innerHeight-90, sb+dy));
    ball.style.right=r+'px'; ball.style.bottom=b+'px';
    menu.style.right=(r+2)+'px'; menu.style.bottom=(b+90)+'px';
  });
  ball.addEventListener('pointerup',function(e){
    if(!dragging) return;
    dragging=false;
    if(moved){
      try{
        localStorage.setItem('urnetdBallPos', JSON.stringify({
          r:parseInt(ball.style.right,10), b:parseInt(ball.style.bottom,10)
        }));
      }catch(err){}
      return;
    }
    menu.classList.toggle('on');
  });
  on('bm-toggle','click',async function(){
    if(!S||S.busy) return;
    if(S.running) await fetch('/api/stop',{method:'POST'});
    else await fetch('/api/start',{method:'POST'});
    poll();
  });
  on('bm-node','click',function(){ showView('node'); menu.classList.remove('on'); });
  document.addEventListener('click',function(e){
    if(!menu.classList.contains('on')) return;
    if(menu.contains(e.target)||ball.contains(e.target)) return;
    menu.classList.remove('on');
  });
})();

(function(){
  try{var transport=localStorage.getItem('urnetdSubTransport');if(transport==='direct'||transport==='wss') $('sub-transport').value=transport}catch(e){}
  var hideGuide=false;
  try{ hideGuide=localStorage.getItem('urnetdGuide')==='0'; }catch(e){}
  if(hideGuide && $('guide')) $('guide').style.display='none';
  var v='dash';
  try{ v=localStorage.getItem('urnetdView')||'dash'; }catch(e){}
  if(!TITLES[v]) v='dash';
  showView(v);
})();

poll(); loadRegions(false); logs();
setInterval(poll,2000);
setInterval(logs,2500);
</script>
</body>
</html>
`
