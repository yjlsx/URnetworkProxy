package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxSubscriptionCountries = 8

const clientProbeIntervalSeconds = 24 * 60 * 60
const maxSubscriptionNodes = 8

type subscriptionNode struct {
	AccountID string `json:"accountId,omitempty"`
	Country   string `json:"country"`
	Slot      int    `json:"slot,omitempty"`
	Port      int    `json:"port"`
}

func subscriptionNodeKey(n subscriptionNode) string {
	if n.Slot <= 1 {
		return n.Country
	}
	return fmt.Sprintf("%s\x00slot:%d", n.Country, n.Slot)
}

func subscriptionNodeLabel(n subscriptionNode) string {
	if n.Slot <= 1 {
		return n.Country
	}
	return fmt.Sprintf("%s-%d", n.Country, n.Slot)
}

type subscriptionManager struct {
	mu         sync.Mutex
	opMu       sync.Mutex
	nodes      []subscriptionNode
	workers    map[string]*Server
	closed     bool
	loadFailed bool
}

var subscriptions = &subscriptionManager{workers: make(map[string]*Server)}

// Export a snapshot of running workers, not merely the checked/saved countries.
func (s *Server) handleSubscriptionLinks(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var running []subscriptionNode
	subscriptions.mu.Lock()
	for _, n := range subscriptions.nodes {
		if worker := subscriptions.workers[subscriptionNodeKey(n)]; worker != nil && worker.accountID == n.AccountID && (worker.port == 0 || worker.port == n.Port) {
			worker.mu.Lock()
			active := worker.running && worker.ready && !worker.busy && !worker.retired
			worker.mu.Unlock()
			if active {
				running = append(running, n)
			}
		}
	}
	subscriptions.mu.Unlock()
	links := make([]map[string]string, 0, len(running))
	for _, n := range running {
		var uri, qx string
		var err error
		if r.URL.Query().Get("transport") == "wss" {
			base := r.URL.Query().Get("base")
			qx, err = renderTunnelSubscription("qx", base, []subscriptionNode{n})
			if err == nil {
				u, _ := url.Parse(base)
				port := u.Port()
				if port == "" {
					port = "443"
				}
				query := url.Values{"security": {"tls"}, "type": {"ws"}, "sni": {u.Hostname()}, "host": {u.Hostname()}, "path": {tunnelPath(n.Port)}}
				uri = (&url.URL{Scheme: "trojan", User: url.User(tunnelPassword(subscriptionNodeKey(n))), Host: net.JoinHostPort(u.Hostname(), port), RawQuery: query.Encode(), Fragment: "URnetwork-" + subscriptionNodeLabel(n)}).String()
			}
		} else {
			host := nodeHostFrom(r.URL.Query().Get("host"))
			qx, err = renderSubscription("qx", host, []subscriptionNode{n}, socksUser, socksPassword())
			if err == nil {
				uri = (&url.URL{Scheme: "socks5", User: url.UserPassword(socksUser, socksPassword()), Host: net.JoinHostPort(host, strconv.Itoa(n.Port)), Fragment: "URnetwork-" + subscriptionNodeLabel(n)}).String()
			}
		}
		if err != nil {
			http.Error(w, "无法生成节点链接："+err.Error(), http.StatusBadRequest)
			return
		}
		links = append(links, map[string]string{"country": n.Country, "label": subscriptionNodeLabel(n), "uri": uri, "qx": strings.TrimSpace(qx)})
	}
	json.NewEncoder(w).Encode(map[string]any{"nodes": links})
}

func subscriptionFile() string { return filepath.Join(filepath.Dir(confFile), "subscriptions.json") }

func validateNodes(nodes []subscriptionNode) error {
	if len(nodes) > maxSubscriptionNodes {
		return fmt.Errorf("最多运行 %d 个节点", maxSubscriptionNodes)
	}
	keys, slots, ports := map[string]bool{}, map[string]bool{}, map[int]bool{}
	for _, n := range nodes {
		slot := n.Slot
		if slot == 0 {
			slot = 1
		}
		key := subscriptionNodeKey(subscriptionNode{Country: n.Country, Slot: slot})
		countrySlot := fmt.Sprintf("%s#%d", n.Country, slot)
		if !validAccountID(n.AccountID) || n.Country == "" || strings.ContainsAny(n.Country, ",\r\n=") || len(n.Country) > 100 || slot < 1 || slot > maxSubscriptionNodes || keys[key] || slots[countrySlot] {
			return fmt.Errorf("国家名称为空、节点序号无效或包含不支持的字符")
		}
		_, panelPort, _ := net.SplitHostPort(listenAddr)
		if n.Port < 1024 || n.Port > 65535 || n.Port == proxyPort || strconv.Itoa(n.Port) == panelPort || ports[n.Port] {
			return fmt.Errorf("订阅端口必须在 1024–65535 内，且不能重复或占用主代理、面板端口")
		}
		keys[key], slots[countrySlot], ports[n.Port] = true, true, true
	}
	return nil
}

// Keep an existing country's port when countries are reordered or added.
func allocateNodes(countries []string, old []subscriptionNode) ([]subscriptionNode, error) {
	nodes := make([]subscriptionNode, 0, len(countries))
	used := map[int]bool{proxyPort: true}
	_, panelPort, _ := net.SplitHostPort(listenAddr)
	p, _ := strconv.Atoi(panelPort)
	used[p] = true
	counts := make(map[string]int)
	for _, c := range countries {
		counts[c]++
		n := subscriptionNode{Country: c, Slot: counts[c]}
		for _, existing := range old {
			if subscriptionNodeKey(existing) == subscriptionNodeKey(n) {
				n.AccountID = existing.AccountID
				n.Port = existing.Port
				used[n.Port] = true
				break
			}
		}
		nodes = append(nodes, n)
	}
	for i := range nodes {
		if nodes[i].Port != 0 {
			continue
		}
		for p := 10000; p <= 65535; p++ {
			if !used[p] {
				nodes[i].Port = p
				used[p] = true
				break
			}
		}
	}
	return nodes, validateNodes(nodes)
}

func (m *subscriptionManager) load() (err error) {
	defer func() { m.mu.Lock(); m.loadFailed = err != nil; m.mu.Unlock() }()
	b, err := os.ReadFile(subscriptionFile())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var nodes []subscriptionNode
	if err := json.Unmarshal(b, &nodes); err != nil {
		return err
	}
	if err := validateNodes(nodes); err != nil {
		return err
	}
	m.mu.Lock()
	m.nodes = nodes
	m.mu.Unlock()
	return nil
}

func (m *subscriptionManager) snapshot() []subscriptionNode {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]subscriptionNode{}, m.nodes...)
}

func (m *subscriptionManager) configure(countries []string) error {
	return m.configureAccounts(countries, nil)
}

func (m *subscriptionManager) usesAccount(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loadFailed {
		return true
	}
	for _, n := range m.nodes {
		if n.AccountID == id {
			return true
		}
	}
	for _, w := range m.workers {
		if w.accountID == id {
			return true
		}
	}
	return false
}

// Missing accountIds in an old request preserve the existing bindings. Only
// a new slot without an explicit selection uses the original default account.
func (m *subscriptionManager) configureAccounts(countries []string, ids map[string][]string) error {
	confMu.Lock()
	defer confMu.Unlock()
	if err := checkConfFile(); err != nil {
		return err
	}
	c := loadConf()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loadFailed {
		return fmt.Errorf("原订阅文件读取失败，已阻止覆盖，请先修复原文件")
	}
	nodes, err := allocateNodes(countries, m.nodes)
	if err != nil {
		return err
	}
	for i, n := range nodes {
		selected, ok := ids[n.Country]
		if !ok {
			continue
		}
		if len(selected) < n.Slot {
			return fmt.Errorf("账号数量与节点数量不匹配")
		}
		id := selected[n.Slot-1]
		if _, found := c.account(id); !found {
			return fmt.Errorf("账号不存在，请刷新后重试")
		}
		existing := false
		for _, old := range m.nodes {
			if subscriptionNodeKey(old) == subscriptionNodeKey(n) && old.AccountID == id {
				existing = true
				break
			}
		}
		if !existing {
			if err := usableAccount(c, id); err != nil {
				return err
			}
		}
		nodes[i].AccountID = id
	}
	b, err := json.MarshalIndent(nodes, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(subscriptionFile()), 0700); err != nil {
		return err
	}
	if err := writePrivateFile(subscriptionFile(), b); err != nil {
		return err
	}
	m.nodes = nodes
	return nil
}

func retireWorker(w *Server) {
	w.opMu.Lock()
	defer w.opMu.Unlock()
	w.mu.Lock()
	w.retired = true
	w.mu.Unlock()
	w.stopLocked()
}

func (m *subscriptionManager) reconcile()               { m.apply(nil) }
func (m *subscriptionManager) refreshAccount(id string) { m.apply(&id) }
func (m *subscriptionManager) apply(refresh *string) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if m.closed {
		return
	}
	nodes := m.snapshot()
	wanted := make(map[string]subscriptionNode)
	for _, n := range nodes {
		wanted[subscriptionNodeKey(n)] = n
	}
	m.mu.Lock()
	var retired []*Server
	for key, w := range m.workers {
		n := wanted[key]
		if refresh != nil {
			continue
		}
		if n.Port != w.port || n.AccountID != w.accountID {
			retired = append(retired, w)
			delete(m.workers, key)
		}
	}
	m.mu.Unlock()
	for _, w := range retired {
		retireWorker(w)
	}
	// Start sequentially to avoid an authentication burst against the upstream API.
	for _, n := range nodes {
		if refresh != nil && n.AccountID != *refresh {
			continue
		}
		key := subscriptionNodeKey(n)
		m.mu.Lock()
		w := m.workers[key]
		// A token refresh may race a saved rebind. Only the full reconcile
		// is allowed to create workers and change their ownership.
		if refresh != nil && (w == nil || w.accountID != *refresh || w.port != n.Port) {
			m.mu.Unlock()
			continue
		}
		fresh := w == nil
		if fresh {
			w = NewServer()
			w.port = n.Port
			w.accountID = n.AccountID
			w.isolated = true
			m.workers[key] = w
		}
		m.mu.Unlock()
		w.mu.Lock()
		running, rev := w.running, w.credential
		w.mu.Unlock()
		if fresh || !running || (refresh != nil && rev != credentialRevision(accountPath(n.AccountID))) {
			w.Switch(n.Country)
		}
	}
}

// qualityLoop runs the optional low-frequency inspection without touching the
// worker lifecycle. It probes one already-running entry at a time, so a daily
// refresh cannot create an authentication burst or interrupt active traffic.
func (m *subscriptionManager) qualityLoop() {
	// Give reconcile a short head start, then perform one initial scan. The
	// regular interval remains one day by default and can be shortened only
	// through the explicit diagnostic environment variable.
	initial := time.NewTimer(30 * time.Second)
	defer initial.Stop()
	select {
	case <-initial.C:
	}
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return
	}
	m.runQualityCycle()
	t := time.NewTicker(subscriptionProbeInterval())
	defer t.Stop()
	for range t.C {
		m.mu.Lock()
		closed = m.closed
		m.mu.Unlock()
		if closed {
			return
		}
		m.runQualityCycle()
	}
}

func (m *subscriptionManager) runQualityCycle() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	nodes := append([]subscriptionNode(nil), m.nodes...)
	m.mu.Unlock()
	for _, node := range nodes {
		done, err := startSubscriptionProbe(node.Port, "quality")
		if err != nil {
			continue
		}
		select {
		case <-done:
		case <-time.After(50 * time.Second):
			continue
		}
		done, err = startSubscriptionProbe(node.Port, "speed")
		if err != nil {
			continue
		}
		select {
		case <-done:
		case <-time.After(50 * time.Second):
		}
	}
}

func (m *subscriptionManager) stopAll() {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	m.closed = true
	workers := m.workers
	m.workers = make(map[string]*Server)
	m.mu.Unlock()
	for _, w := range workers {
		retireWorker(w)
	}
}

func validSubscriptionHost(host string) bool {
	return net.ParseIP(host) != nil || isHostname(host)
}

// renderAutoSelectGroup adds an opt-in mihomo/Clash health-check group.
// The subscription still contains only real, independently reachable country
// workers; observed upstream IP history is never exported as a node.
func renderAutoSelectGroup(b *strings.Builder, nodes []subscriptionNode, url string) {
	b.WriteString("proxy-groups:\n  - name: URnetwork-自动优选\n    type: url-test\n")
	fmt.Fprintf(b, "    url: %s\n    interval: %d\n    tolerance: 100\n    timeout: 6000\n    lazy: true\n    max-failed-times: 3\n    proxies:\n", yamlQuote(url), clientProbeIntervalSeconds)
	for _, n := range nodes {
		b.WriteString("      - " + yamlQuote("URnetwork-"+subscriptionNodeLabel(n)) + "\n")
	}
	b.WriteString("  - name: URnetwork\n    type: select\n    proxies:\n")
	for _, n := range nodes {
		b.WriteString("      - " + yamlQuote("URnetwork-"+subscriptionNodeLabel(n)) + "\n")
	}
	b.WriteString("      - URnetwork-自动优选\n")
}

func renderSubscription(format, host string, nodes []subscriptionNode, user, pass string) (string, error) {
	if !validSubscriptionHost(host) {
		return "", fmt.Errorf("节点地址无效")
	}
	if len(nodes) == 0 {
		return "", fmt.Errorf("请先选择订阅国家并保存")
	}
	var b strings.Builder
	if format == "qx" {
		if strings.ContainsAny(user+pass, ",\r\n") || strings.TrimSpace(user) != user || strings.TrimSpace(pass) != pass {
			return "", fmt.Errorf("Quantumult X 不支持当前凭据中的分隔符或首尾空格，请更换 SOCKS5 凭据")
		}
		for _, n := range nodes {
			if strings.ContainsAny(subscriptionNodeLabel(n), ",\r\n=") {
				return "", fmt.Errorf("国家名称包含不支持的字符")
			}
			fmt.Fprintf(&b, "socks5=%s, username=%s, password=%s, udp-relay=false, tag=URnetwork-%s\n", net.JoinHostPort(host, strconv.Itoa(n.Port)), user, pass, subscriptionNodeLabel(n))
		}
		return b.String(), nil
	}
	b.WriteString("# URnetwork 多国家订阅\ndns:\n  proxy-server-nameserver: [223.5.5.5, 1.1.1.1]\nproxies:\n")
	for _, n := range nodes {
		fmt.Fprintf(&b, "  - name: %s\n    type: socks5\n    server: %s\n    port: %d\n    username: %s\n    password: %s\n    udp: false\n", yamlQuote("URnetwork-"+subscriptionNodeLabel(n)), yamlQuote(host), n.Port, yamlQuote(user), yamlQuote(pass))
	}
	renderAutoSelectGroup(&b, nodes, "https://www.gstatic.com/generate_204")
	b.WriteString("rules:\n  - MATCH,URnetwork\n")
	return b.String(), nil
}

func (s *Server) handleSubscriptions(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fail := func(status int, err error) {
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
	}
	if r.Method == "POST" {
		var body struct {
			Countries []string `json:"countries"`
			Nodes     []struct {
				Country    string   `json:"country"`
				Count      int      `json:"count"`
				AccountIDs []string `json:"accountIds"`
			} `json:"nodes"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&body); err != nil {
			fail(400, err)
			return
		}
		ids := map[string][]string{}
		countries := body.Countries
		if body.Nodes != nil {
			countries = nil
			seen := make(map[string]bool, len(body.Nodes))
			for _, requested := range body.Nodes {
				if seen[requested.Country] {
					fail(400, fmt.Errorf("国家重复，请在同一行调整节点数量"))
					return
				}
				seen[requested.Country] = true
				if requested.Count < 1 || requested.Count > maxSubscriptionNodes || len(countries)+requested.Count > maxSubscriptionNodes {
					fail(400, fmt.Errorf("每个国家至少 1 个节点，总数最多 %d 个", maxSubscriptionNodes))
					return
				}
				if requested.AccountIDs != nil {
					if len(requested.AccountIDs) != requested.Count {
						fail(400, fmt.Errorf("请为每个节点选择一个账号"))
						return
					}
					ids[requested.Country] = requested.AccountIDs
				}
				for i := 0; i < requested.Count; i++ {
					countries = append(countries, requested.Country)
				}
			}
		} else {
			seen := make(map[string]bool, len(countries))
			for _, country := range countries {
				if seen[country] {
					fail(400, fmt.Errorf("国家重复"))
					return
				}
				seen[country] = true
			}
		}
		if len(countries) > maxSubscriptionNodes {
			fail(400, fmt.Errorf("最多运行 %d 个节点", maxSubscriptionNodes))
			return
		}
		// Known saved countries remain removable/editable when the upstream directory is offline.
		known := map[string]bool{}
		for _, n := range subscriptions.snapshot() {
			known[n.Country] = true
		}
		if len(countries) > 0 {
			regions, err := s.loadRegions(false)
			for _, region := range regions {
				known[region.Name] = true
			}
			for _, country := range countries {
				if !known[country] {
					if err != nil {
						fail(502, err)
					} else {
						fail(400, fmt.Errorf("未知国家: %s", country))
					}
					return
				}
			}
		}
		if err := subscriptions.configureAccounts(countries, ids); err != nil {
			fail(400, err)
			return
		}
		go subscriptions.reconcile()
	} else if r.Method != "GET" {
		w.WriteHeader(405)
		return
	}
	c := loadConf()
	subscriptions.mu.Lock()
	nodes := append([]subscriptionNode{}, subscriptions.nodes...)
	states := make([]map[string]any, 0, len(nodes))
	for _, n := range nodes {
		state := map[string]any{"country": n.Country, "port": n.Port, "running": false, "ready": false, "busy": false, "error": "", "probeError": "", "exitIP": "", "exitVerifiedAt": nil, "latencyMs": int64(0), "exitHistory": []exitObservation{}}
		state["accountId"] = n.AccountID
		state["accountName"] = c.accountName(n.AccountID)
		state["slot"] = n.Slot
		state["label"] = subscriptionNodeLabel(n)
		if worker := subscriptions.workers[subscriptionNodeKey(n)]; worker != nil && worker.accountID == n.AccountID && (worker.port == 0 || worker.port == n.Port) {
			worker.mu.Lock()
			state["running"] = worker.running
			state["ready"] = worker.ready
			state["busy"] = worker.busy
			state["error"] = worker.lastErr
			state["exitIP"] = worker.exitIP
			if !worker.exitVerifiedAt.IsZero() {
				state["exitVerifiedAt"] = worker.exitVerifiedAt
			}
			state["probeError"] = worker.probeErr
			state["latencyMs"] = worker.latency
			state["exitHistory"] = append([]exitObservation(nil), worker.exitHistory...)
			worker.mu.Unlock()
		} else {
			state["busy"] = !subscriptions.closed
			state["qualityRank"] = -1
			states = append(states, state)
			continue
		}
		probe := nodeProbeStateFor(n.Port)
		probe.mu.Lock()
		state["quality"] = probe.Quality
		if !probe.QualityAt.IsZero() {
			state["qualityAt"] = probe.QualityAt
		} else {
			state["qualityAt"] = nil
		}
		state["qualityError"] = probe.QualityErr
		state["qualityBusy"] = probe.QualityBusy
		state["speedMbps"] = probe.SpeedMbps
		if !probe.SpeedAt.IsZero() {
			state["speedAt"] = probe.SpeedAt
		} else {
			state["speedAt"] = nil
		}
		state["speedError"] = probe.SpeedErr
		state["speedBusy"] = probe.SpeedBusy
		state["qualityRank"] = nodeProbeRank(state["running"].(bool), state["ready"].(bool), probe.Quality, probe.SpeedMbps, state["latencyMs"].(int64))
		probe.mu.Unlock()
		states = append(states, state)
	}
	subscriptions.mu.Unlock()
	probeBusy := isNodeProbeRunning()
	json.NewEncoder(w).Encode(map[string]any{"nodes": states, "accounts": accountViews(c, nodes), "nodeHost": nodeHostFrom(""), "bindHost": env("URNET_BIND_HOST", "0.0.0.0"), "maxCountries": maxSubscriptionCountries, "maxNodes": maxSubscriptionNodes, "probeBusy": probeBusy, "clashPath": "/sub/" + subToken() + ".yaml", "qxPath": "/sub/" + subToken() + ".conf"})
}
