package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type nodeProbeState struct {
	mu          sync.Mutex
	Quality     nodeQuality `json:"quality,omitempty"`
	QualityAt   time.Time   `json:"qualityAt,omitempty"`
	QualityErr  string      `json:"qualityError,omitempty"`
	QualityBusy bool        `json:"qualityBusy"`
	SpeedMbps   float64     `json:"speedMbps,omitempty"`
	SpeedAt     time.Time   `json:"speedAt,omitempty"`
	SpeedErr    string      `json:"speedError,omitempty"`
	SpeedBusy   bool        `json:"speedBusy"`
}

var (
	nodeProbeStates  sync.Map
	nodeProbeGate    sync.Mutex
	nodeProbeRunning bool
)

const defaultSubscriptionProbeInterval = 24 * time.Hour

func subscriptionProbeInterval() time.Duration {
	if raw := strings.TrimSpace(os.Getenv("URNET_QUALITY_PROBE_INTERVAL")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d >= time.Minute {
			return d
		}
	}
	return defaultSubscriptionProbeInterval
}

func isNodeProbeRunning() bool {
	nodeProbeGate.Lock()
	defer nodeProbeGate.Unlock()
	return nodeProbeRunning
}

func nodeProbeStateFor(port int) *nodeProbeState {
	if state, ok := nodeProbeStates.Load(port); ok {
		return state.(*nodeProbeState)
	}
	state := &nodeProbeState{}
	actual, _ := nodeProbeStates.LoadOrStore(port, state)
	return actual.(*nodeProbeState)
}

func resetNodeProbeState(port int) {
	nodeProbeStates.Delete(port)
}

// nodeProbeRank is deliberately deterministic. It ranks measured facts only;
// an unmeasured node does not receive a made-up quality score.
func nodeProbeRank(running, ready bool, q nodeQuality, speedMbps float64, latencyMs int64) int {
	// Running status alone is not quality evidence. Unknown nodes sort last.
	if !running || !ready {
		return -1
	}
	measured := q.IP != "" || speedMbps > 0
	if !measured {
		return -1
	}
	rank := 0
	if q.IP != "" {
		rank += 100
	}
	if q.CountryMatch != nil {
		if *q.CountryMatch {
			rank += 500
		} else {
			rank -= 500
		}
	}
	if q.RiskScore != nil {
		rank += 100 - max(0, min(100, *q.RiskScore))
	}
	if q.Residential != nil {
		if *q.Residential {
			rank += 200
		} else {
			rank -= 200
		}
	}
	if speedMbps > 0 {
		rank += int(math.Min(speedMbps, 1000))
	}
	if latencyMs > 0 {
		rank += max(0, 500-int(min(latencyMs, 500)))
	}
	// A measured but poor node is still measured. Keep it above the -1
	// sentinel used for unknown/unready nodes so the UI does not call it
	// "未评分" or accidentally treat it as an untested candidate.
	if rank < 0 {
		rank = 0
	}
	return rank
}

type subscriptionProbeTarget struct {
	port       int
	kind       string
	worker     *Server
	country    string
	done       chan struct{}
	state      *nodeProbeState
	workerDone chan struct{}
}

func findSubscriptionProbeTarget(port int, kind string) (*subscriptionProbeTarget, error) {
	if kind != "quality" && kind != "speed" {
		return nil, errors.New("检测类型无效")
	}
	var worker *Server
	var country string
	subscriptions.mu.Lock()
	for _, node := range subscriptions.nodes {
		if node.Port == port {
			country = node.Country
			worker = subscriptions.workers[subscriptionNodeKey(node)]
			if worker != nil && worker.accountID != node.AccountID {
				worker = nil
			}
			break
		}
	}
	subscriptions.mu.Unlock()
	if worker == nil {
		return nil, errors.New("找不到该订阅节点")
	}
	worker.mu.Lock()
	if !worker.running || !worker.ready || worker.busy || worker.retired {
		worker.mu.Unlock()
		return nil, errors.New("节点当前未就绪，检测未启动")
	}
	workerDone := worker.probeDone
	worker.mu.Unlock()
	if workerDone == nil {
		return nil, errors.New("节点当前未就绪，检测未启动")
	}
	state := nodeProbeStateFor(port)
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.QualityBusy || state.SpeedBusy {
		return nil, errors.New("该节点已有检测正在运行")
	}
	if kind == "quality" {
		// A failed or replaced session must not display an old successful result.
		state.Quality = nodeQuality{}
		state.QualityAt = time.Time{}
		state.QualityErr = ""
		state.QualityBusy = true
	} else {
		state.SpeedMbps = 0
		state.SpeedAt = time.Time{}
		state.SpeedErr = ""
		state.SpeedBusy = true
	}
	return &subscriptionProbeTarget{port: port, kind: kind, worker: worker, country: country, state: state, workerDone: workerDone}, nil
}

func startSubscriptionProbe(port int, kind string) (<-chan struct{}, error) {
	target, err := findSubscriptionProbeTarget(port, kind)
	if err != nil {
		return nil, err
	}
	nodeProbeGate.Lock()
	if nodeProbeRunning {
		nodeProbeGate.Unlock()
		target.state.mu.Lock()
		if kind == "quality" {
			target.state.QualityBusy = false
		} else {
			target.state.SpeedBusy = false
		}
		target.state.mu.Unlock()
		return nil, errors.New("另一个节点正在检测，请稍后再试")
	}
	nodeProbeRunning = true
	nodeProbeGate.Unlock()
	target.done = make(chan struct{})
	go runSubscriptionProbe(target)
	return target.done, nil
}

func runSubscriptionProbe(target *subscriptionProbeTarget) {
	defer close(target.done)
	defer func() {
		nodeProbeGate.Lock()
		nodeProbeRunning = false
		nodeProbeGate.Unlock()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if target.kind == "quality" {
		quality, err := probeNodeQuality(ctx, target.worker.proxyPort(), target.country)
		target.worker.mu.Lock()
		same := target.worker.probeDone == target.workerDone && target.worker.running && !target.worker.retired
		target.worker.mu.Unlock()
		target.state.mu.Lock()
		if same {
			if err != nil {
				target.state.Quality = nodeQuality{}
				target.state.QualityAt = time.Time{}
				target.state.QualityErr = err.Error()
			} else {
				target.state.Quality = quality
				target.state.QualityAt = time.Now()
				target.state.QualityErr = ""
			}
		}
		target.state.QualityBusy = false
		target.state.mu.Unlock()
		return
	}
	speed, err := probeNodeSpeed(ctx, target.worker.proxyPort())
	target.worker.mu.Lock()
	same := target.worker.probeDone == target.workerDone && target.worker.running && !target.worker.retired
	target.worker.mu.Unlock()
	target.state.mu.Lock()
	if same {
		if err != nil {
			target.state.SpeedMbps = 0
			target.state.SpeedAt = time.Time{}
			target.state.SpeedErr = err.Error()
		} else {
			target.state.SpeedMbps = speed
			target.state.SpeedAt = time.Now()
			target.state.SpeedErr = ""
		}
	}
	target.state.SpeedBusy = false
	target.state.mu.Unlock()
}

func writeProbeError(w http.ResponseWriter, status int, message string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}

// handleSubscriptionProbe performs an explicit quality or bounded speed check
// against one configured running worker. It never restarts or changes a worker.
func (s *Server) handleSubscriptionProbe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var request struct {
		Port int    `json:"port"`
		Kind string `json:"kind"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&request); err != nil {
		writeProbeError(w, http.StatusBadRequest, "检测请求无效")
		return
	}
	if request.Kind != "quality" && request.Kind != "speed" {
		writeProbeError(w, http.StatusBadRequest, "检测类型无效")
		return
	}
	if _, err := startSubscriptionProbe(request.Port, request.Kind); err != nil {
		status := http.StatusConflict
		if err.Error() == "找不到该订阅节点" {
			status = http.StatusNotFound
		}
		writeProbeError(w, status, err.Error())
		return
	}
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "started"})
}

func (s *Server) handleSubscriptionProbeStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	port, err := strconv.Atoi(r.URL.Query().Get("port"))
	if err != nil || port < 1 || port > 65535 {
		writeProbeError(w, http.StatusBadRequest, "端口无效")
		return
	}
	state := nodeProbeStateFor(port)
	state.mu.Lock()
	defer state.mu.Unlock()
	_ = json.NewEncoder(w).Encode(state)
}

func (q nodeQuality) String() string { return fmt.Sprintf("%s/%s", q.Country, q.IP) }
