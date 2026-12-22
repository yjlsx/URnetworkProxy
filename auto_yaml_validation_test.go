package main

import (
	"os"
	"testing"
)

func TestWriteSubscriptionYAMLForLocalValidation(t *testing.T) {
	nodes := []subscriptionNode{{Country: "Japan", Port: 10000}, {Country: "United States", Port: 10001}}
	direct, err := renderSubscription("clash", "example.com", nodes, "testuser", "testpass")
	if err != nil {
		t.Fatal(err)
	}
	tunnel, err := renderTunnelSubscription("clash", "https://panel.example.com", nodes)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.TempDir()+"/urnetd-direct-validation.yaml", []byte(direct), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.TempDir()+"/urnetd-tunnel-validation.yaml", []byte(tunnel), 0600); err != nil {
		t.Fatal(err)
	}
}
