package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxNodeSpeedProbeBytes = int64(1_000_000)

type nodeQuality struct {
	IP           string `json:"ip,omitempty"`
	Country      string `json:"country,omitempty"`
	CountryCode  string `json:"countryCode,omitempty"`
	CountryMatch *bool  `json:"countryMatch,omitempty"`
	Residential  *bool  `json:"residential,omitempty"`
	RiskScore    *int   `json:"riskScore,omitempty"`
}

func newNodeProbeClient(port int, timeout time.Duration) *http.Client {
	host := env("URNET_BIND_HOST", "0.0.0.0")
	if host == "0.0.0.0" {
		host = "127.0.0.1"
	} else if host == "::" {
		host = "::1"
	}
	proxyAddr := net.JoinHostPort(host, strconv.Itoa(port))
	transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		h, p, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		pn, err := strconv.Atoi(p)
		if err != nil {
			return nil, err
		}
		return socks5Dial(proxyAddr, socksUser, socksPassword(), h, pn, 12*time.Second)
	}}
	return &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func normalizedCountryName(country string) string {
	country = strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(country)), " "))
	switch country {
	case "united states of america", "usa", "us":
		return "united states"
	case "united kingdom of great britain and northern ireland", "great britain", "uk":
		return "united kingdom"
	case "korea, republic of", "south korea":
		return "south korea"
	case "korea, democratic people's republic of", "north korea":
		return "north korea"
	case "russian federation":
		return "russia"
	case "viet nam":
		return "vietnam"
	case "czechia":
		return "czech republic"
	case "uae":
		return "united arab emirates"
	default:
		return country
	}
}

func probeNodeQuality(ctx context.Context, port int, expectedCountry string) (nodeQuality, error) {
	client := newNodeProbeClient(port, 25*time.Second)
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://my.ippure.com/v1/info", nil)
	if err != nil {
		return nodeQuality{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nodeQuality{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nodeQuality{}, fmt.Errorf("IP 质量服务返回 HTTP %d", resp.StatusCode)
	}
	var ippure struct {
		IP            string `json:"ip"`
		CountryCode   string `json:"countryCode"`
		IsResidential *bool  `json:"isResidential"`
		FraudScore    *int   `json:"fraudScore"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32769)).Decode(&ippure); err != nil {
		return nodeQuality{}, errors.New("IP 质量服务响应格式无效")
	}
	if len(ippure.IP) > 64 || len(ippure.CountryCode) > 8 {
		return nodeQuality{}, errors.New("IP 质量服务响应字段过长")
	}
	result := nodeQuality{IP: strings.TrimSpace(ippure.IP), CountryCode: strings.ToUpper(strings.TrimSpace(ippure.CountryCode)), Residential: ippure.IsResidential}
	if ippure.FraudScore != nil && *ippure.FraudScore >= 0 && *ippure.FraudScore <= 100 {
		result.RiskScore = ippure.FraudScore
	}
	if result.IP == "" {
		return nodeQuality{}, errors.New("IP 质量服务没有返回出口 IP")
	}
	geoReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ipwho.is/"+url.PathEscape(result.IP), nil)
	if err != nil {
		return nodeQuality{}, err
	}
	geoResp, err := client.Do(geoReq)
	if err != nil {
		return nodeQuality{}, fmt.Errorf("出口国家查询失败：%w", err)
	}
	defer geoResp.Body.Close()
	if geoResp.StatusCode != http.StatusOK {
		return nodeQuality{}, fmt.Errorf("出口国家查询返回 HTTP %d", geoResp.StatusCode)
	}
	var geo struct {
		Success     bool   `json:"success"`
		Country     string `json:"country"`
		CountryCode string `json:"country_code"`
	}
	if err := json.NewDecoder(io.LimitReader(geoResp.Body, 32769)).Decode(&geo); err != nil || !geo.Success {
		return nodeQuality{}, errors.New("出口国家查询响应无效")
	}
	result.Country = strings.TrimSpace(geo.Country)
	if result.CountryCode == "" {
		result.CountryCode = strings.ToUpper(strings.TrimSpace(geo.CountryCode))
	}
	if expected := normalizedCountryName(expectedCountry); expected != "" && normalizedCountryName(result.Country) != "" {
		match := expected == normalizedCountryName(result.Country)
		result.CountryMatch = &match
	}
	return result, nil
}

func probeNodeSpeed(ctx context.Context, port int) (float64, error) {
	client := newNodeProbeClient(port, 30*time.Second)
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://speed.cloudflare.com/__down?bytes=1000000", nil)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("测速服务返回 HTTP %d", resp.StatusCode)
	}
	bytes, err := io.Copy(io.Discard, io.LimitReader(resp.Body, maxNodeSpeedProbeBytes+1))
	if err != nil {
		return 0, err
	}
	if bytes <= 0 || bytes > maxNodeSpeedProbeBytes {
		return 0, errors.New("测速样本大小超出限制")
	}
	seconds := time.Since(start).Seconds()
	if seconds <= 0 {
		return 0, errors.New("测速耗时无效")
	}
	return math.Round(float64(bytes*8)/seconds/1_000_000*100) / 100, nil
}
