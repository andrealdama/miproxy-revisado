package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUIBarrier(t *testing.T) {
	h := protectUI(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	for _, tc := range []struct {
		host, origin, method, path, header string
		want                               int
	}{
		{"127.0.0.1:8081", "", "GET", "/", "", 204},
		{"evil.test", "", "GET", "/", "", 403},
		{"127.0.0.1:8081", "https://evil.test", "POST", "/api/history/clear", "1", 403},
		{"127.0.0.1:8081", "", "GET", "/api/history", "", 403},
		{"127.0.0.1:8081", "", "GET", "/api/intercept/toggle", "1", 405},
		{"127.0.0.1:8081", "http://127.0.0.1:8081", "POST", "/api/history/clear", "1", 204},
	} {
		r := httptest.NewRequest(tc.method, "http://"+tc.host+tc.path, nil)
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("X-MiProxy-UI", tc.header)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%+v got %d", tc, w.Code)
		}
	}
}
func TestScope(t *testing.T) {
	a := &ProxyApp{}
	if a.inScope("example.test") {
		t.Fatal("empty scope")
	}
	a.scope = []string{"example.test"}
	if !a.inScope("example.test:443") || a.inScope("notexample.test") {
		t.Fatal("scope mismatch")
	}
}
func TestPrivacy(t *testing.T) {
	a := &ProxyApp{scope: []string{"example.test"}, entryByID: map[int]*Entry{}, historyFile: filepath.Join(t.TempDir(), "history.jsonl")}
	a.recordEntry(&Entry{Host: "example.test", URL: "https://user:pass@example.test/?token=abc", ReqBody: "private-patient-data", RespBody: "private-response", ReqHeaders: map[string]string{"Authorization": "Bearer abc"}})
	b, err := os.ReadFile(a.historyFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"user:pass", "private-patient-data", "private-response", "Bearer abc"} {
		if strings.Contains(string(b), v) {
			t.Fatalf("leaked %s", v)
		}
	}
}
func TestOversizedHistory(t *testing.T) {
	p := filepath.Join(t.TempDir(), "history.jsonl")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Truncate(maxHistoryBytes + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	a := &ProxyApp{historyFile: p}
	a.loadHistoryFromDisk()
	if len(a.entries) != 0 {
		t.Fatal("oversized history loaded")
	}
}
