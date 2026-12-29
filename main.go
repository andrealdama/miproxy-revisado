//go:build !js

package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

//go:embed index.html
var indexHTML []byte

const (
	maxEntriesInMemory = 200
	maxHistoryBytes    = 32 << 20
	interceptTimeout   = 2 * time.Minute
)

type Entry struct {
	ID            int               `json:"id"`
	Timestamp     string            `json:"timestamp"`
	Method        string            `json:"method"`
	URL           string            `json:"url"`
	Host          string            `json:"host"`
	Path          string            `json:"path"`
	Scheme        string            `json:"scheme"`
	Status        int               `json:"status"`
	DurationMs    int64             `json:"durationMs"`
	SizeBytes     int               `json:"sizeBytes"`
	ReqHeaders    map[string]string `json:"reqHeaders"`
	RespHeaders   map[string]string `json:"respHeaders"`
	ReqBody       string            `json:"reqBody"`
	RespBody      string            `json:"respBody"`
	RawReq        string            `json:"rawReq"`
	RawResp       string            `json:"rawResp"`
	IsWebSocket   bool              `json:"isWebSocket"`
	WSMessages    []WSMessage       `json:"wsMessages,omitempty"`
	Color         string            `json:"color"`
	Note          string            `json:"note"`
	Findings      []PassiveFinding  `json:"findings"`
	RedirectChain []RedirectHop     `json:"redirectChain,omitempty"`
}

type EntryMeta struct {
	Color string `json:"color"`
	Note  string `json:"note"`
}

type WSMessage struct {
	Direction string `json:"direction"`
	Payload   string `json:"payload"`
	Timestamp string `json:"timestamp"`
}

type PassiveFinding struct {
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
}

type RedirectHop struct {
	Status int    `json:"status"`
	URL    string `json:"url"`
}

type PendingIntercept struct {
	ID         string            `json:"id"`
	Method     string            `json:"method"`
	URL        string            `json:"url"`
	Headers    map[string]string `json:"headers"`
	Body       string            `json:"body"`
	CreatedAt  string            `json:"createdAt"`
	decisionCh chan interceptDecision
}

type interceptDecision struct {
	Action  string            `json:"action"`
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

type MatchReplaceRule struct {
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
	Target  string `json:"target"`
	Name    string `json:"name"`
	Search  string `json:"search"`
	Replace string `json:"replace"`
	IsRegex bool   `json:"isRegex"`
}

type PersistedConfig struct {
	Scope []string           `json:"scope"`
	Rules []MatchReplaceRule `json:"rules"`
}

type SitemapNode struct {
	Host  string         `json:"host"`
	Paths map[string]int `json:"paths"`
}

type ProxyApp struct {
	mu              sync.RWMutex
	nextID          int
	entries         []*Entry
	entryByID       map[int]*Entry
	metaByID        map[int]EntryMeta
	scope           []string
	interceptOn     bool
	pending         map[string]*PendingIntercept
	rules           []MatchReplaceRule
	caCert          *x509.Certificate
	caKey           *ecdsa.PrivateKey
	certCache       map[string]*tls.Certificate
	dataDir         string
	historyFile     string
	metaFile        string
	configFile      string
	insecureTLS     bool
	httpClientNoRed *http.Client
	httpClientRedir *http.Client
}

func newProxyApp() *ProxyApp {
	home, _ := os.UserHomeDir()
	dataDir := filepath.Join(home, ".miproxy")
	_ = os.MkdirAll(dataDir, 0o700)
	insecureTLS := os.Getenv("MIPROXY_INSECURE_TLS") == "1"

	app := &ProxyApp{
		nextID:      1,
		entries:     make([]*Entry, 0, 512),
		entryByID:   make(map[int]*Entry),
		metaByID:    make(map[int]EntryMeta),
		scope:       []string{},
		pending:     make(map[string]*PendingIntercept),
		certCache:   make(map[string]*tls.Certificate),
		dataDir:     dataDir,
		historyFile: filepath.Join(dataDir, "history.jsonl"),
		metaFile:    filepath.Join(dataDir, "meta.json"),
		configFile:  filepath.Join(dataDir, "config.json"),
		insecureTLS: insecureTLS,
		rules:       []MatchReplaceRule{{ID: "rule-1", Enabled: false, Target: "header", Name: "X-Proxy-Lab", Replace: "miproxy-authorized"}},
	}

	tlsCfg := &tls.Config{InsecureSkipVerify: insecureTLS}
	app.httpClientNoRed = &http.Client{
		Timeout:   20 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	app.httpClientRedir = &http.Client{
		Timeout:   20 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
	}

	if err := app.initCA(); err != nil {
		log.Fatalf("Error inicializando CA local: %v", err)
	}
	app.loadConfigFromDisk()
	app.loadMetaFromDisk()
	app.loadHistoryFromDisk()
	return app
}

func (a *ProxyApp) initCA() error {
	certPath := filepath.Join(a.dataDir, "ca.crt")
	keyPath := filepath.Join(a.dataDir, "ca.key")
	if certPEM, errCert := os.ReadFile(certPath); errCert == nil {
		if keyPEM, errKey := os.ReadFile(keyPath); errKey == nil {
			bc, _ := pemDecode(certPEM)
			bk, _ := pemDecode(keyPEM)
			if bc != nil && bk != nil {
				cert, err1 := x509.ParseCertificate(bc.Bytes)
				key, err2 := x509.ParseECPrivateKey(bk.Bytes)
				if err1 == nil && err2 == nil && cert.IsCA && cert.KeyUsage&x509.KeyUsageCertSign != 0 && time.Now().After(cert.NotBefore) && time.Now().Before(cert.NotAfter) && key.PublicKey.Equal(cert.PublicKey) {
					a.caCert = cert
					a.caKey = key
					return nil
				}
			}
		}
	}
	for _, path := range []string{certPath, keyPath} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			return fmt.Errorf("CA existente inválida o incompleta; no se sobrescribe")
		}
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "miproxy Local CA", Organization: []string{"miproxy Lab"}},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(3650 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}
	if err := os.WriteFile(certPath, pemEncode("CERTIFICATE", der), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, pemEncode("EC PRIVATE KEY", keyDER), 0o600); err != nil {
		return err
	}
	a.caCert = cert
	a.caKey = priv
	return nil
}

func (a *ProxyApp) certForHost(host string) (*tls.Certificate, error) {
	hostname := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		hostname = h
	}
	a.mu.RLock()
	if c, ok := a.certCache[hostname]; ok {
		a.mu.RUnlock()
		return c, nil
	}
	a.mu.RUnlock()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: hostname},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(hostname); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{hostname}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.caCert, &priv.PublicKey, a.caKey)
	if err != nil {
		return nil, err
	}
	tlsCert := &tls.Certificate{Certificate: [][]byte{der, a.caCert.Raw}, PrivateKey: priv}
	a.mu.Lock()
	a.certCache[hostname] = tlsCert
	a.mu.Unlock()
	return tlsCert, nil
}

var (
	sensitiveParamRegex = regexp.MustCompile(`(?i)(password|passwd|pwd|secret|client_secret|access_token|refresh_token|token|sentry_key|api[_-]?key|auth|session|jwt|bearer|code)=([^&\s"']+)`)
	sensitiveJSONRegex  = regexp.MustCompile(`(?i)"(password|passwd|pwd|secret|client_secret|access_token|refresh_token|authorization|cookie|set-cookie|api[_-]?key|token)"\s*:\s*"[^"]*"`)
	bearerRegex         = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*`)
)

func isSensitiveHeader(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	return lk == "authorization" || lk == "cookie" || lk == "set-cookie" || lk == "x-api-key" ||
		strings.Contains(lk, "token") || strings.Contains(lk, "secret") || strings.Contains(lk, "password")
}

func isSensitiveQueryKey(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	return strings.Contains(lk, "token") || strings.Contains(lk, "secret") || strings.Contains(lk, "password") ||
		strings.Contains(lk, "key") || strings.Contains(lk, "auth") || lk == "code"
}

func redactHeaders(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		if isSensitiveHeader(k) {
			out[k] = "[OCULTO]"
		} else {
			out[k] = redactText(v)
		}
	}
	return out
}

func redactText(s string) string {
	s = sensitiveParamRegex.ReplaceAllString(s, "${1}=[OCULTO]")
	s = sensitiveJSONRegex.ReplaceAllString(s, `"${1}":"[OCULTO]"`)
	return bearerRegex.ReplaceAllString(s, "${1} [OCULTO]")
}

func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return redactText(raw)
	}
	u.User = nil
	q := u.Query()
	changed := false
	for k := range q {
		if isSensitiveQueryKey(k) {
			q.Set(k, "[OCULTO]")
			changed = true
		}
	}
	if changed {
		u.RawQuery = q.Encode()
	}
	return redactText(u.String())
}

func maybeGunzip(headers map[string]string, body []byte) string {
	if strings.Contains(strings.ToLower(headers["Content-Encoding"]), "gzip") && len(body) > 0 {
		if gr, err := gzip.NewReader(bytes.NewReader(body)); err == nil {
			defer gr.Close()
			if dec, err := io.ReadAll(io.LimitReader(gr, 8<<20)); err == nil {
				return string(dec)
			}
		}
	}
	return string(body)
}

func runPassiveScan(respHeaders map[string]string, respBody string) []PassiveFinding {
	findings := []PassiveFinding{}
	checkHeader := func(h, title, detail string) {
		for k := range respHeaders {
			if strings.EqualFold(k, h) {
				return
			}
		}
		findings = append(findings, PassiveFinding{Severity: "BAJA", Title: title, Detail: detail})
	}
	checkHeader("X-Content-Type-Options", "Falta X-Content-Type-Options", "Recomendado: nosniff.")
	checkHeader("X-Frame-Options", "Falta X-Frame-Options", "Considerar DENY/SAMEORIGIN o CSP.")
	checkHeader("Content-Security-Policy", "Falta Content-Security-Policy", "Mitiga XSS e inyección.")
	return findings
}

func (a *ProxyApp) applyMatchReplace(method, rawURL string, headers map[string]string, body string) (string, map[string]string, string) {
	a.mu.RLock()
	rules := append([]MatchReplaceRule(nil), a.rules...)
	a.mu.RUnlock()
	outH := make(map[string]string, len(headers))
	for k, v := range headers {
		outH[k] = v
	}
	outB := body
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if r.Target == "header" && strings.TrimSpace(r.Name) != "" {
			if r.Search == "" {
				outH[r.Name] = r.Replace
			} else if cur, ok := outH[r.Name]; ok {
				outH[r.Name] = replaceMaybeRegex(cur, r.Search, r.Replace, r.IsRegex)
			}
		} else if r.Target == "body" && r.Search != "" {
			outB = replaceMaybeRegex(outB, r.Search, r.Replace, r.IsRegex)
		}
	}
	return method, outH, outB
}

func replaceMaybeRegex(src, search, repl string, isRegex bool) string {
	if !isRegex {
		return strings.ReplaceAll(src, search, repl)
	}
	re, err := regexp.Compile(search)
	if err != nil {
		return src
	}
	return re.ReplaceAllString(src, repl)
}

func (a *ProxyApp) loadConfigFromDisk() {
	data, err := os.ReadFile(a.configFile)
	if err != nil {
		return
	}
	var cfg PersistedConfig
	if json.Unmarshal(data, &cfg) == nil {
		if cfg.Scope != nil {
			a.scope = cfg.Scope
		}
		if len(cfg.Rules) > 0 {
			a.rules = cfg.Rules
		}
	}
}

func (a *ProxyApp) saveConfigLocked() {
	if b, err := json.MarshalIndent(PersistedConfig{Scope: a.scope, Rules: a.rules}, "", "  "); err == nil {
		_ = os.WriteFile(a.configFile, b, 0o600)
	}
}

func (a *ProxyApp) loadMetaFromDisk() {
	data, err := os.ReadFile(a.metaFile)
	if err != nil {
		return
	}
	var m map[int]EntryMeta
	if json.Unmarshal(data, &m) == nil && m != nil {
		a.metaByID = m
	}
}

func (a *ProxyApp) saveMetaLocked() {
	if b, err := json.MarshalIndent(a.metaByID, "", "  "); err == nil {
		_ = os.WriteFile(a.metaFile, b, 0o600)
	}
}

func (a *ProxyApp) recordEntry(e *Entry) {
	if !a.inScope(e.Host) {
		return
	}
	e.URL = redactURL(e.URL)
	e.Path = redactText(e.Path)
	e.ReqHeaders = redactHeaders(e.ReqHeaders)
	e.RespHeaders = redactHeaders(e.RespHeaders)
	e.ReqBody = "[CUERPO NO ALMACENADO]"
	e.RespBody = "[CUERPO NO ALMACENADO]"
	e.RawReq = buildRawReq(e.Method, e.URL, e.ReqHeaders, e.ReqBody)
	e.RawResp = buildRawResp(e.Status, e.RespHeaders, e.RespBody)
	e.Findings = runPassiveScan(e.RespHeaders, e.RespBody)

	a.mu.Lock()
	e.ID = a.nextID
	a.nextID++
	if meta, ok := a.metaByID[e.ID]; ok {
		if e.Color == "" {
			e.Color = meta.Color
		}
		if e.Note == "" {
			e.Note = meta.Note
		}
	}
	a.entries = append(a.entries, e)
	a.entryByID[e.ID] = e
	if len(a.entries) > maxEntriesInMemory {
		ev := a.entries[0]
		a.entries = a.entries[1:]
		delete(a.entryByID, ev.ID)
	}
	line, _ := json.Marshal(e)
	defer a.mu.Unlock()
	if st, err := os.Stat(a.historyFile); err == nil && st.Size()+int64(len(line)+1) > maxHistoryBytes {
		log.Print("Historial lleno; persistencia suspendida")
		return
	}

	if f, err := os.OpenFile(a.historyFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		if _, err := f.Write(append(line, '\n')); err != nil {
			log.Printf("Error guardando historial: %v", err)
		}
		_ = f.Close()
	}
}

func (a *ProxyApp) loadHistoryFromDisk() {
	if st, err := os.Stat(a.historyFile); err == nil && st.Size() > maxHistoryBytes {
		log.Print("Historial excede límite; no se carga")
		return
	}
	data, err := os.ReadFile(a.historyFile)
	if err != nil {
		return
	}
	for _, ln := range strings.Split(string(data), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		var e Entry
		if json.Unmarshal([]byte(ln), &e) == nil {
			cp := e
			if meta, ok := a.metaByID[cp.ID]; ok {
				cp.Color = meta.Color
				cp.Note = meta.Note
			}
			a.entries = append(a.entries, &cp)
			a.entryByID[cp.ID] = &cp
			if len(a.entries) > maxEntriesInMemory {
				ev := a.entries[0]
				a.entries = a.entries[1:]
				delete(a.entryByID, ev.ID)
			}
			if cp.ID >= a.nextID {
				a.nextID = cp.ID + 1
			}
		}
	}
}

func buildRawReq(method, rawURL string, h map[string]string, body string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", method, rawURL)
	for k, v := range h {
		fmt.Fprintf(&b, "%s: %s\r\n", k, v)
	}
	b.WriteString("\r\n" + body)
	return b.String()
}

func buildRawResp(status int, h map[string]string, body string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	for k, v := range h {
		fmt.Fprintf(&b, "%s: %s\r\n", k, v)
	}
	b.WriteString("\r\n" + body)
	return b.String()
}

func (a *ProxyApp) inScope(host string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if len(a.scope) == 0 {
		return false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	h := strings.ToLower(host)
	for _, s := range a.scope {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" && (h == s || strings.HasSuffix(h, "."+s)) {
			return true
		}
	}
	return false
}

func (a *ProxyApp) handleProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		a.handleConnect(w, r)
		return
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	targetURL := r.URL.String()
	if !strings.HasPrefix(targetURL, "http") {
		targetURL = fmt.Sprintf("%s://%s%s", scheme, r.Host, r.RequestURI)
	}
	a.forwardHTTP(w, r, targetURL, scheme)
}

func (a *ProxyApp) handleConnect(w http.ResponseWriter, r *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Hijacking no soportado", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	cert, err := a.certForHost(r.Host)
	if err != nil {
		_ = clientConn.Close()
		return
	}
	tlsConn := tls.Server(clientConn, &tls.Config{Certificates: []tls.Certificate{*cert}, NextProtos: []string{"http/1.1"}})
	if err := tlsConn.Handshake(); err != nil {
		_ = clientConn.Close()
		return
	}
	defer tlsConn.Close()

	reader := bufio.NewReader(tlsConn)
	for {
		req, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		targetURL := fmt.Sprintf("https://%s%s", r.Host, req.RequestURI)
		if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
			a.handleWebSocketMITM(tlsConn, reader, req, targetURL, r.Host)
			return
		}
		resp := a.executeOutgoing(req.Context(), req.Method, targetURL, headerMap(req.Header), readBodyLimit(req.Body, 8<<20), true, r.Host)
		_ = resp.Write(tlsConn)
		_ = req.Body.Close()
	}
}

func (a *ProxyApp) handleWebSocketMITM(clientConn net.Conn, clientReader *bufio.Reader, req *http.Request, targetURL, host string) {
	dialAddr := host
	if !strings.Contains(dialAddr, ":") {
		dialAddr += ":443"
	}
	upstream, err := tls.Dial("tcp", dialAddr, &tls.Config{InsecureSkipVerify: a.insecureTLS})
	if err != nil {
		return
	}
	defer upstream.Close()
	_ = req.Write(upstream)
	upReader := bufio.NewReader(upstream)
	resp, err := http.ReadResponse(upReader, req)
	if err != nil {
		return
	}
	_ = resp.Write(clientConn)

	entry := &Entry{Timestamp: time.Now().Format(time.RFC3339), Method: "WS", URL: targetURL, Host: host, Path: req.URL.Path, Scheme: "wss", Status: resp.StatusCode, ReqHeaders: headerMap(req.Header), RespHeaders: headerMap(resp.Header), IsWebSocket: true}
	a.recordEntry(entry)

	pump := func(src *bufio.Reader, dst io.Writer, dir string) {
		for {
			op, payload, raw, err := readWSFrame(src)
			if len(raw) > 0 {
				_, _ = dst.Write(raw)
			}
			if err != nil {
				return
			}
			desc := "[CONTENIDO NO ALMACENADO]"
			if op != 1 {
				desc = fmt.Sprintf("[OP=%d %dB]", op, len(payload))
			}
			a.mu.Lock()
			if len(entry.WSMessages) < 500 {
				entry.WSMessages = append(entry.WSMessages, WSMessage{Direction: dir, Payload: desc, Timestamp: time.Now().Format("15:04:05")})
			}
			a.mu.Unlock()
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); pump(clientReader, upstream, "OUT") }()
	go func() { defer wg.Done(); pump(upReader, clientConn, "IN") }()
	wg.Wait()
}

func readWSFrame(r *bufio.Reader) (byte, []byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, nil, err
	}
	raw := append([]byte(nil), hdr[:]...)
	op := hdr[0] & 0x0f
	masked := (hdr[1] & 0x80) != 0
	length := uint64(hdr[1] & 0x7f)
	if length == 126 {
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return op, nil, raw, err
		}
		raw = append(raw, ext[:]...)
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	} else if length == 127 {
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return op, nil, raw, err
		}
		raw = append(raw, ext[:]...)
		length = binary.BigEndian.Uint64(ext[:])
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return op, nil, raw, err
		}
		raw = append(raw, mask[:]...)
	}
	if length > 4<<20 {
		return op, nil, raw, fmt.Errorf("frame grande")
	}
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return op, nil, raw, err
		}
		raw = append(raw, payload...)
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return op, payload, raw, nil
}

func (a *ProxyApp) forwardHTTP(w http.ResponseWriter, r *http.Request, targetURL, scheme string) {
	body := readBodyLimit(r.Body, 8<<20)
	_ = r.Body.Close()
	resp := a.executeOutgoing(r.Context(), r.Method, targetURL, headerMap(r.Header), body, false, r.Host)
	for k, v := range resp.Header {
		for _, vv := range v {
			w.Header().Add(k, vv)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
	_ = resp.Body.Close()
}

func (a *ProxyApp) executeOutgoing(ctx context.Context, method, rawURL string, headers map[string]string, body string, isHTTPS bool, host string) *http.Response {
	a.mu.RLock()
	interceptOn := a.interceptOn
	a.mu.RUnlock()

	if interceptOn {
		id := fmt.Sprintf("int-%d", time.Now().UnixNano())
		pend := &PendingIntercept{ID: id, Method: method, URL: rawURL, Headers: redactHeaders(headers), Body: body, CreatedAt: time.Now().Format("15:04:05"), decisionCh: make(chan interceptDecision, 1)}
		a.mu.Lock()
		a.pending[id] = pend
		a.mu.Unlock()
		tCtx, cancel := context.WithTimeout(ctx, interceptTimeout)
		defer cancel()
		var dec interceptDecision
		select {
		case dec = <-pend.decisionCh:
		case <-tCtx.Done():
			a.mu.Lock()
			delete(a.pending, id)
			a.mu.Unlock()
			dec = interceptDecision{Action: "drop"}
		}
		if dec.Action == "drop" {
			return &http.Response{StatusCode: http.StatusGatewayTimeout, Header: http.Header{"Content-Type": []string{"text/plain"}}, Body: io.NopCloser(strings.NewReader("Descartado por interceptor"))}
		}
		if dec.Method != "" {
			method = dec.Method
		}
		if dec.URL != "" {
			rawURL = dec.URL
		}
		if dec.Headers != nil {
			headers = dec.Headers
		}
		body = dec.Body
	}

	method, headers, body = a.applyMatchReplace(method, rawURL, headers, body)
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, method, rawURL, strings.NewReader(body))
	if err != nil {
		return errorResp(err)
	}
	for k, v := range headers {
		if !strings.EqualFold(k, "Host") && !strings.EqualFold(k, "Content-Length") {
			req.Header.Set(k, v)
		}
	}
	resp, err := a.httpClientNoRed.Do(req)
	if err != nil {
		return errorResp(err)
	}
	rawRespBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	_ = resp.Body.Close()
	dur := time.Since(start).Milliseconds()
	respH := headerMap(resp.Header)
	respBodyStr := maybeGunzip(respH, rawRespBody)

	if a.inScope(host) {
		u, _ := url.Parse(rawURL)
		path := "/"
		if u != nil && u.Path != "" {
			path = u.Path
		}
		scheme := "http"
		if isHTTPS {
			scheme = "https"
		}
		a.recordEntry(&Entry{Timestamp: time.Now().Format(time.RFC3339), Method: method, URL: rawURL, Host: host, Path: path, Scheme: scheme, Status: resp.StatusCode, DurationMs: dur, SizeBytes: len(rawRespBody), ReqHeaders: headers, RespHeaders: respH, ReqBody: body, RespBody: respBodyStr})
	}
	resp.Body = io.NopCloser(bytes.NewReader(rawRespBody))
	return resp
}

func (a *ProxyApp) sendProbe(ctx context.Context, method, rawURL string, headers map[string]string, body string) (int, int, string, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, strings.NewReader(body))
	if err != nil {
		return 0, 0, "", err
	}
	for k, v := range headers {
		if !strings.EqualFold(k, "Host") && !strings.EqualFold(k, "Content-Length") {
			req.Header.Set(k, v)
		}
	}
	resp, err := a.httpClientNoRed.Do(req)
	if err != nil {
		return 0, 0, "", err
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	_ = resp.Body.Close()
	txt := redactText(maybeGunzip(headerMap(resp.Header), raw))
	return resp.StatusCode, len(raw), txt, nil
}

func processPayload(val, mode string) string {
	switch mode {
	case "base64":
		return base64.StdEncoding.EncodeToString([]byte(val))
	case "url":
		return url.QueryEscape(val)
	case "hex":
		return hex.EncodeToString([]byte(val))
	case "md5":
		s := md5.Sum([]byte(val))
		return hex.EncodeToString(s[:])
	case "sha1":
		s := sha1.Sum([]byte(val))
		return hex.EncodeToString(s[:])
	case "sha256":
		s := sha256.Sum256([]byte(val))
		return hex.EncodeToString(s[:])
	default:
		return val
	}
}

func buildAttackSets(mode string, sets [][]string) [][]string {
	if len(sets) == 0 {
		return nil
	}
	switch mode {
	case "battering":
		out := make([][]string, len(sets[0]))
		for i, v := range sets[0] {
			row := make([]string, len(sets))
			for j := range sets {
				row[j] = v
			}
			out[i] = row
		}
		return out
	case "pitchfork":
		minLen := len(sets[0])
		for _, s := range sets[1:] {
			if len(s) < minLen {
				minLen = len(s)
			}
		}
		out := make([][]string, minLen)
		for i := 0; i < minLen; i++ {
			row := make([]string, len(sets))
			for j := range sets {
				row[j] = sets[j][i]
			}
			out[i] = row
		}
		return out
	case "cluster":
		out := [][]string{{}}
		for _, s := range sets {
			next := make([][]string, 0, len(out)*len(s))
			for _, p := range out {
				for _, it := range s {
					if len(next) >= 400 {
						return next
					}
					cp := append(append([]string(nil), p...), it)
					next = append(next, cp)
				}
			}
			out = next
		}
		return out
	default:
		out := make([][]string, len(sets[0]))
		for i, v := range sets[0] {
			out[i] = []string{v}
		}
		return out
	}
}

func (a *ProxyApp) registerAPI(mux *http.ServeMux) {
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(indexHTML)
	})
	mux.HandleFunc("/api/info", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"insecureTLS": a.insecureTLS, "caPath": filepath.Join(a.dataDir, "ca.crt")})
	})

	mux.HandleFunc("/api/history", func(w http.ResponseWriter, r *http.Request) {
		q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
		sinceID := parseID(r.URL.Query().Get("since_id"))
		a.mu.RLock()
		out := make([]*Entry, 0, len(a.entries))
		for _, e := range a.entries {
			if sinceID > 0 && e.ID <= sinceID {
				continue
			}
			if q == "" || strings.Contains(strings.ToLower(e.URL), q) || strings.Contains(strings.ToLower(e.Method), q) || strings.Contains(strings.ToLower(e.Note), q) {
				cp := *e
				cp.WSMessages = append([]WSMessage(nil), e.WSMessages...)
				out = append(out, &cp)
			}
		}
		a.mu.RUnlock()
		writeJSON(w, out)
	})

	mux.HandleFunc("/api/history/clear", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Método no permitido", http.StatusMethodNotAllowed)
			return
		}
		a.mu.Lock()
		if _, err := os.Stat(a.historyFile); err == nil {
			_ = os.Rename(a.historyFile, filepath.Join(a.dataDir, fmt.Sprintf("history-%s.jsonl", time.Now().Format("20060102-150405"))))
		}
		a.entries = make([]*Entry, 0, 512)
		a.entryByID = make(map[int]*Entry)
		a.mu.Unlock()
		writeJSON(w, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/entry", func(w http.ResponseWriter, r *http.Request) {
		id := parseID(r.URL.Query().Get("id"))
		a.mu.Lock()
		defer a.mu.Unlock()
		e, ok := a.entryByID[id]
		if !ok {
			http.Error(w, "No encontrado", http.StatusNotFound)
			return
		}
		if r.Method == http.MethodPost {
			var patch EntryMeta
			_ = json.NewDecoder(r.Body).Decode(&patch)
			e.Color, e.Note = patch.Color, patch.Note
			a.metaByID[id] = patch
			a.saveMetaLocked()
		}
		writeJSON(w, e)
	})

	mux.HandleFunc("/api/scope", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var payload struct {
				Scope []string `json:"scope"`
			}
			_ = json.NewDecoder(r.Body).Decode(&payload)
			a.mu.Lock()
			a.scope = payload.Scope
			a.saveConfigLocked()
			a.mu.Unlock()
		}
		a.mu.RLock()
		defer a.mu.RUnlock()
		writeJSON(w, map[string]any{"scope": a.scope})
	})

	mux.HandleFunc("/api/intercept/toggle", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		a.interceptOn = !a.interceptOn
		on := a.interceptOn
		a.mu.Unlock()
		writeJSON(w, map[string]any{"enabled": on})
	})
	mux.HandleFunc("/api/intercept/pending", func(w http.ResponseWriter, r *http.Request) {
		a.mu.RLock()
		list := make([]*PendingIntercept, 0, len(a.pending))
		for _, p := range a.pending {
			list = append(list, p)
		}
		a.mu.RUnlock()
		writeJSON(w, list)
	})
	mux.HandleFunc("/api/intercept/resolve", func(w http.ResponseWriter, r *http.Request) {
		var dec struct {
			ID      string            `json:"id"`
			Action  string            `json:"action"`
			Method  string            `json:"method"`
			URL     string            `json:"url"`
			Headers map[string]string `json:"headers"`
			Body    string            `json:"body"`
		}
		_ = json.NewDecoder(r.Body).Decode(&dec)
		a.mu.Lock()
		p, ok := a.pending[dec.ID]
		if ok {
			delete(a.pending, dec.ID)
		}
		a.mu.Unlock()
		if ok {
			p.decisionCh <- interceptDecision{Action: dec.Action, Method: dec.Method, URL: dec.URL, Headers: dec.Headers, Body: dec.Body}
		}
		writeJSON(w, map[string]any{"ok": ok})
	})
	mux.HandleFunc("/api/intercept/drop-all", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		list := make([]*PendingIntercept, 0, len(a.pending))
		for id, p := range a.pending {
			list = append(list, p)
			delete(a.pending, id)
		}
		a.mu.Unlock()
		for _, p := range list {
			select {
			case p.decisionCh <- interceptDecision{Action: "drop"}:
			default:
			}
		}
		writeJSON(w, map[string]any{"dropped": len(list)})
	})

	mux.HandleFunc("/api/resend", func(w http.ResponseWriter, r *http.Request) {
		var reqData struct {
			Method          string            `json:"method"`
			URL             string            `json:"url"`
			Headers         map[string]string `json:"headers"`
			Body            string            `json:"body"`
			FollowRedirects bool              `json:"followRedirects"`
		}
		if err := json.NewDecoder(r.Body).Decode(&reqData); err != nil {
			http.Error(w, "JSON inválido", http.StatusBadRequest)
			return
		}
		method, headers, body := a.applyMatchReplace(reqData.Method, reqData.URL, reqData.Headers, reqData.Body)
		client := a.httpClientNoRed
		if reqData.FollowRedirects {
			client = a.httpClientRedir
		}
		start := time.Now()
		req, err := http.NewRequestWithContext(r.Context(), method, reqData.URL, strings.NewReader(body))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		for k, v := range headers {
			if !strings.EqualFold(k, "Host") && !strings.EqualFold(k, "Content-Length") {
				req.Header.Set(k, v)
			}
		}
		resp, err := client.Do(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		_ = resp.Body.Close()
		writeJSON(w, map[string]any{"status": resp.StatusCode, "durationMs": time.Since(start).Milliseconds(), "sizeBytes": len(raw), "headers": redactHeaders(headerMap(resp.Header)), "body": redactText(maybeGunzip(headerMap(resp.Header), raw))})
	})

	mux.HandleFunc("/api/rules", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var rules []MatchReplaceRule
			if err := json.NewDecoder(r.Body).Decode(&rules); err != nil {
				http.Error(w, "JSON inválido", http.StatusBadRequest)
				return
			}
			for _, rule := range rules {
				if rule.IsRegex && rule.Search != "" {
					if _, err := regexp.Compile(rule.Search); err != nil {
						http.Error(w, "Regex inválida: "+err.Error(), http.StatusBadRequest)
						return
					}
				}
			}
			a.mu.Lock()
			a.rules = rules
			a.saveConfigLocked()
			a.mu.Unlock()
		}
		a.mu.RLock()
		defer a.mu.RUnlock()
		writeJSON(w, a.rules)
	})

	mux.HandleFunc("/api/sitemap", func(w http.ResponseWriter, r *http.Request) {
		a.mu.RLock()
		nodes := map[string]*SitemapNode{}
		for _, e := range a.entries {
			n, ok := nodes[e.Host]
			if !ok {
				n = &SitemapNode{Host: e.Host, Paths: map[string]int{}}
				nodes[e.Host] = n
			}
			n.Paths[e.Path]++
		}
		a.mu.RUnlock()
		writeJSON(w, nodes)
	})

	mux.HandleFunc("/api/har/import", func(w http.ResponseWriter, r *http.Request) {
		var har struct {
			Log struct {
				Entries []struct {
					Request struct {
						Method   string                         `json:"method"`
						URL      string                         `json:"url"`
						Headers  []struct{ Name, Value string } `json:"headers"`
						PostData struct{ Text string }          `json:"postData"`
					} `json:"request"`
					Response struct {
						Status  int                            `json:"status"`
						Headers []struct{ Name, Value string } `json:"headers"`
						Content struct{ Text string }          `json:"content"`
					} `json:"response"`
					Time float64 `json:"time"`
				} `json:"entries"`
			} `json:"log"`
		}
		if err := json.NewDecoder(r.Body).Decode(&har); err != nil {
			http.Error(w, "HAR inválido", http.StatusBadRequest)
			return
		}
		for _, he := range har.Log.Entries {
			u, _ := url.Parse(he.Request.URL)
			host, path, scheme := "", "/", "http"
			if u != nil {
				host = u.Host
				if u.Path != "" {
					path = u.Path
				}
				if u.Scheme != "" {
					scheme = u.Scheme
				}
			}
			reqH, respH := map[string]string{}, map[string]string{}
			for _, h := range he.Request.Headers {
				reqH[h.Name] = h.Value
			}
			for _, h := range he.Response.Headers {
				respH[h.Name] = h.Value
			}
			a.recordEntry(&Entry{Timestamp: time.Now().Format(time.RFC3339), Method: he.Request.Method, URL: he.Request.URL, Host: host, Path: path, Scheme: scheme, Status: he.Response.Status, DurationMs: int64(he.Time), SizeBytes: len(he.Response.Content.Text), ReqHeaders: reqH, RespHeaders: respH, ReqBody: he.Request.PostData.Text, RespBody: he.Response.Content.Text})
		}
		writeJSON(w, map[string]any{"imported": len(har.Log.Entries)})
	})

	mux.HandleFunc("/api/intruder", func(w http.ResponseWriter, r *http.Request) {
		var cfg struct {
			AttackType      string            `json:"attackType"`
			Method          string            `json:"method"`
			URL             string            `json:"url"`
			Headers         map[string]string `json:"headers"`
			Body            string            `json:"body"`
			Marker          string            `json:"marker"`
			PayloadSets     [][]string        `json:"payloadSets"`
			ProcessMode     string            `json:"processMode"`
			GrepPattern     string            `json:"grepPattern"`
			GrepRegex       bool              `json:"grepRegex"`
			RequestsPerSec  float64           `json:"requestsPerSec"`
			FollowRedirects bool              `json:"followRedirects"`
		}
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, "JSON inválido", http.StatusBadRequest)
			return
		}
		if cfg.Method == "" {
			cfg.Method = "GET"
		}
		if cfg.Marker == "" {
			cfg.Marker = "§"
		}
		if cfg.RequestsPerSec <= 0 || cfg.RequestsPerSec > 10 {
			cfg.RequestsPerSec = 2
		}
		var grepRE *regexp.Regexp
		if cfg.GrepPattern != "" && cfg.GrepRegex {
			re, err := regexp.Compile(cfg.GrepPattern)
			if err != nil {
				http.Error(w, "Grep regex inválida: "+err.Error(), http.StatusBadRequest)
				return
			}
			grepRE = re
		}
		combos := buildAttackSets(cfg.AttackType, cfg.PayloadSets)
		delay := time.Duration(float64(time.Second) / cfg.RequestsPerSec)

		type resultRow struct {
			Payloads    []string `json:"payloads"`
			Processed   []string `json:"processed"`
			Status      int      `json:"status"`
			SizeBytes   int      `json:"sizeBytes"`
			DurationMs  int64    `json:"durationMs"`
			GrepMatches []string `json:"grepMatches"`
			Snippet     string   `json:"snippet"`
			Error       string   `json:"error,omitempty"`
		}
		results := make([]resultRow, 0, len(combos))
		ctx := r.Context()
		for i, combo := range combos {
			if ctx.Err() != nil {
				break
			}
			if i > 0 {
				select {
				case <-ctx.Done():
					break
				case <-time.After(delay):
				}
			}
			if ctx.Err() != nil {
				break
			}
			proc := make([]string, len(combo))
			for j, p := range combo {
				proc[j] = processPayload(p, cfg.ProcessMode)
			}
			u, b := cfg.URL, cfg.Body
			for _, pv := range proc {
				u = strings.Replace(u, cfg.Marker, url.QueryEscape(pv), 1)
				b = strings.Replace(b, cfg.Marker, pv, 1)
			}
			_, h, b := a.applyMatchReplace(cfg.Method, u, cfg.Headers, b)
			start := time.Now()
			st, sz, txt, err := a.sendProbe(ctx, cfg.Method, u, h, b)
			if err != nil {
				results = append(results, resultRow{Payloads: combo, Processed: proc, DurationMs: time.Since(start).Milliseconds(), Error: err.Error()})
				continue
			}
			var matches []string
			if cfg.GrepPattern != "" {
				if grepRE != nil {
					matches = append(matches, grepRE.FindAllString(txt, 5)...)
				} else if strings.Contains(txt, cfg.GrepPattern) {
					matches = append(matches, cfg.GrepPattern)
				}
			}
			snip := txt
			if len(snip) > 180 {
				snip = snip[:180] + "..."
			}
			results = append(results, resultRow{Payloads: combo, Processed: proc, Status: st, SizeBytes: sz, DurationMs: time.Since(start).Milliseconds(), GrepMatches: matches, Snippet: snip})
		}
		writeJSON(w, results)
	})

	// --- 1. Autorize ---
	mux.HandleFunc("/api/autorize", func(w http.ResponseWriter, r *http.Request) {
		var reqData struct {
			Method       string            `json:"method"`
			URL          string            `json:"url"`
			Headers      map[string]string `json:"headers"`
			Body         string            `json:"body"`
			SecondCookie string            `json:"secondCookie"`
			SecondAuth   string            `json:"secondAuth"`
			ExpectDenied bool              `json:"expectDenied"`
		}
		if err := json.NewDecoder(r.Body).Decode(&reqData); err != nil {
			http.Error(w, "JSON inválido", http.StatusBadRequest)
			return
		}
		baseSt, baseSz, _, err := a.sendProbe(r.Context(), reqData.Method, reqData.URL, reqData.Headers, reqData.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}

		noAuthH := map[string]string{}
		for k, v := range reqData.Headers {
			if !strings.EqualFold(k, "Cookie") && !strings.EqualFold(k, "Authorization") {
				noAuthH[k] = v
			}
		}
		noAuthSt, noAuthSz, _, _ := a.sendProbe(r.Context(), reqData.Method, reqData.URL, noAuthH, reqData.Body)

		secH := map[string]string{}
		for k, v := range reqData.Headers {
			secH[k] = v
		}
		delete(secH, "Cookie")
		delete(secH, "cookie")
		delete(secH, "Authorization")
		delete(secH, "authorization")
		if strings.TrimSpace(reqData.SecondCookie) != "" {
			secH["Cookie"] = reqData.SecondCookie
		}
		if strings.TrimSpace(reqData.SecondAuth) != "" {
			secH["Authorization"] = reqData.SecondAuth
		}
		secSt, secSz, _, _ := a.sendProbe(r.Context(), reqData.Method, reqData.URL, secH, reqData.Body)

		isAllowed := func(st int) bool { return st >= 200 && st < 300 }
		flagNoAuth := reqData.ExpectDenied && isAllowed(noAuthSt)
		flagSecond := reqData.ExpectDenied && isAllowed(secSt)

		writeJSON(w, map[string]any{
			"base":       map[string]int{"status": baseSt, "size": baseSz},
			"noAuth":     map[string]int{"status": noAuthSt, "size": noAuthSz},
			"secondUser": map[string]int{"status": secSt, "size": secSz},
			"flagNoAuth": flagNoAuth,
			"flagSecond": flagSecond,
			"summary":    fmt.Sprintf("Base=%d/%dB | SinAuth=%d/%dB | Usuario2=%d/%dB", baseSt, baseSz, noAuthSt, noAuthSz, secSt, secSz),
		})
	})

	// --- 2. Param Miner básico ---
	mux.HandleFunc("/api/param-miner", func(w http.ResponseWriter, r *http.Request) {
		var reqData struct {
			Method  string            `json:"method"`
			URL     string            `json:"url"`
			Headers map[string]string `json:"headers"`
			Body    string            `json:"body"`
			Target  string            `json:"target"` // "query" | "header"
			Names   []string          `json:"names"`
		}
		if err := json.NewDecoder(r.Body).Decode(&reqData); err != nil {
			http.Error(w, "JSON inválido", http.StatusBadRequest)
			return
		}
		if len(reqData.Names) > 100 {
			reqData.Names = reqData.Names[:100]
		}
		baseSt, baseSz, baseTxt, err := a.sendProbe(r.Context(), reqData.Method, reqData.URL, reqData.Headers, reqData.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		baseSum := sha256.Sum256([]byte(baseTxt))

		type pmRow struct {
			Name    string `json:"name"`
			Status  int    `json:"status"`
			Size    int    `json:"size"`
			Changed bool   `json:"changed"`
		}
		rows := make([]pmRow, 0, len(reqData.Names))
		for _, name := range reqData.Names {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			probeVal := "miproxy1"
			u := reqData.URL
			h := map[string]string{}
			for k, v := range reqData.Headers {
				h[k] = v
			}
			if reqData.Target == "header" {
				h[name] = probeVal
			} else {
				sep := "?"
				if strings.Contains(u, "?") {
					sep = "&"
				}
				u = u + sep + url.QueryEscape(name) + "=" + probeVal
			}
			st, sz, txt, err := a.sendProbe(r.Context(), reqData.Method, u, h, reqData.Body)
			if err != nil {
				continue
			}
			sum := sha256.Sum256([]byte(txt))
			changed := st != baseSt || sz != baseSz || sum != baseSum
			rows = append(rows, pmRow{Name: name, Status: st, Size: sz, Changed: changed})
		}
		writeJSON(w, map[string]any{"baseStatus": baseSt, "baseSize": baseSz, "results": rows})
	})

	// --- 3. JWT Editor (alg: none y HS256) ---
	mux.HandleFunc("/api/jwt/sign", func(w http.ResponseWriter, r *http.Request) {
		var reqData struct {
			Header  string `json:"header"`
			Payload string `json:"payload"`
			Alg     string `json:"alg"` // "none" | "HS256"
			Secret  string `json:"secret"`
		}
		if err := json.NewDecoder(r.Body).Decode(&reqData); err != nil {
			http.Error(w, "JSON inválido", http.StatusBadRequest)
			return
		}
		var hdrMap map[string]any
		if err := json.Unmarshal([]byte(reqData.Header), &hdrMap); err != nil {
			http.Error(w, "Header JSON inválido", http.StatusBadRequest)
			return
		}
		var payMap map[string]any
		if err := json.Unmarshal([]byte(reqData.Payload), &payMap); err != nil {
			http.Error(w, "Payload JSON inválido", http.StatusBadRequest)
			return
		}
		alg := reqData.Alg
		if alg == "" {
			alg = "none"
		}
		hdrMap["alg"] = alg
		if _, ok := hdrMap["typ"]; !ok {
			hdrMap["typ"] = "JWT"
		}
		hBytes, _ := json.Marshal(hdrMap)
		pBytes, _ := json.Marshal(payMap)
		signingInput := base64.RawURLEncoding.EncodeToString(hBytes) + "." + base64.RawURLEncoding.EncodeToString(pBytes)

		var token string
		if strings.EqualFold(alg, "none") {
			token = signingInput + "."
		} else {
			mac := hmac.New(sha256.New, []byte(reqData.Secret))
			mac.Write([]byte(signingInput))
			sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
			token = signingInput + "." + sig
		}
		writeJSON(w, map[string]any{"token": token})
	})
}

func headerMap(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		out[k] = strings.Join(v, ", ")
	}
	return out
}
func readBodyLimit(rc io.ReadCloser, limit int64) string {
	if rc == nil {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(rc, limit))
	return string(b)
}
func errorResp(err error) *http.Response {
	return &http.Response{StatusCode: http.StatusBadGateway, Header: http.Header{"Content-Type": []string{"text/plain; charset=utf-8"}}, Body: io.NopCloser(strings.NewReader("Error de proxy: " + err.Error()))}
}
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}
func parseID(s string) int { var id int; _, _ = fmt.Sscanf(s, "%d", &id); return id }
func pemDecode(b []byte) (*struct{ Bytes []byte }, error) {
	start := bytes.Index(b, []byte("-----BEGIN "))
	if start < 0 {
		return nil, fmt.Errorf("no PEM")
	}
	endLine := bytes.Index(b[start:], []byte("\n"))
	if endLine < 0 {
		return nil, fmt.Errorf("no PEM endline")
	}
	bodyStart := start + endLine + 1
	end := bytes.Index(b[bodyStart:], []byte("-----END "))
	if end < 0 {
		return nil, fmt.Errorf("no PEM footer")
	}
	clean := strings.NewReplacer("\n", "", "\r", "").Replace(string(b[bodyStart : bodyStart+end]))
	der, err := base64.StdEncoding.DecodeString(clean)
	if err != nil {
		return nil, err
	}
	return &struct{ Bytes []byte }{Bytes: der}, nil
}
func pemEncode(typ string, der []byte) []byte {
	b64 := base64.StdEncoding.EncodeToString(der)
	var lines []string
	for i := 0; i < len(b64); i += 64 {
		end := i + 64
		if end > len(b64) {
			end = len(b64)
		}
		lines = append(lines, b64[i:end])
	}
	return []byte(fmt.Sprintf("-----BEGIN %s-----\n%s\n-----END %s-----\n", typ, strings.Join(lines, "\n"), typ))
}

func main() {
	app := newProxyApp()
	proxySrv := &http.Server{Addr: "127.0.0.1:8080", Handler: http.HandlerFunc(app.handleProxy), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}
	uiMux := http.NewServeMux()
	app.registerAPI(uiMux)
	uiSrv := &http.Server{Addr: "127.0.0.1:8081", Handler: protectUI(uiMux), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 64 << 10}
	log.Printf("miproxy iniciado | Proxy: http://127.0.0.1:8080 | Interfaz: http://127.0.0.1:8081 | InsecureTLS=%v", app.insecureTLS)
	go func() {
		if err := proxySrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Error en proxy 8080: %v", err)
		}
	}()
	if err := uiSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Error en interfaz 8081: %v", err)
	}
}
