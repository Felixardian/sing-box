package httpdebug

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func httpAPIScript(t *testing.T, rule HTTPScript) *compiledScript {
	t.Helper()
	if rule.Pattern == "" {
		rule.Pattern = "."
	}
	if rule.Phase == "" {
		rule.Phase = "request"
	}
	if rule.TimeoutMS == 0 {
		rule.TimeoutMS = 2000
	}
	program, err := CompileScripts(&ScriptsConfig{HTTP: []HTTPScript{rule}}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	return &program.http[0]
}

func TestScriptCapabilitiesValidateWithoutExecuting(t *testing.T) {
	for _, invalid := range []string{
		`{"http_client":{"allowed_origins":["https://*.test"]}}`,
		`{"http_client":{"allowed_origins":["https://api.test/path"]}}`,
		`{"http_client":{"allowed_origins":["https://api.test?"]}}`,
		`{"http_client":{"allowed_origins":["https://api.test#"]}}`,
		`{"http_client":{"allowed_origins":["https://user@api.test"]}}`,
		`{"http_client":{"allowed_origins":["file:///tmp"]}}`,
		`{"http_client":{"allowed_origins":["http://api.test:0"]}}`,
		`{"http_client":{"allowed_origins":["http://api.test:65536"]}}`,
		`{"http_client":{"max_requests":-1}}`,
		`{"http_client":{"max_body_bytes":-2}}`,
		`{"http_client":{"proxy":"http://other.test"}}`,
		`{"storage_namespace":"../other"}`,
		`{"storage_namespace":"/absolute"}`,
		`{"storage_namespace":"."}`,
		`{"storage_namespace":"with space"}`,
		`{"storage_namespace":"名字"}`,
	} {
		for _, kind := range []string{"http", "cron", "event", "generic"} {
			var rule map[string]any
			if err := json.Unmarshal([]byte(invalid), &rule); err != nil {
				t.Fatal(err)
			}
			rule["source"] = "throw Error('validation executed a script');"
			rule["disabled"] = true
			if kind == "http" {
				rule["pattern"], rule["phase"] = ".", "request"
			} else if kind == "cron" {
				rule["cron"] = "* * * * *"
			} else if kind == "event" {
				rule["event"] = ScriptEventNetworkChanged
			}
			content, _ := json.Marshal(map[string]any{kind: []any{rule}})
			var config ScriptsConfig
			if err := json.Unmarshal(content, &config); err == nil {
				t.Errorf("accepted invalid %s capability: %s", kind, invalid)
			}
		}
	}
	if policy, err := compileScriptHTTP(&ScriptHTTPOptions{MaxRequests: 5}, false); err != nil || policy.maxRequests != 5 {
		t.Fatal("explicit total request cap was not preserved", err)
	}
	if err := validateStorageNamespace(strings.Repeat("n", 65)); err != nil {
		t.Fatal("long namespace rejected", err)
	}
	origins := make([]string, 17)
	for i := range origins {
		origins[i] = "https://api" + strings.Repeat("a", i) + ".test"
	}
	if _, err := compileScriptHTTP(&ScriptHTTPOptions{AllowedOrigins: origins}, false); err != nil {
		t.Fatal("large valid origin allowlist rejected", err)
	}
	policy, err := compileScriptHTTP(&ScriptHTTPOptions{AllowedOrigins: []string{"https://API.TEST.:443/", "http://[::1]:8080"}}, false)
	if err != nil || !policy.origins["https://api.test:443"] || !policy.origins["http://[::1]:8080"] {
		t.Fatalf("origin normalization: %+v %v", policy, err)
	}
}

func TestHTTPProcessingScriptsUseRoutedClientInBothPhases(t *testing.T) {
	wire := encodedBody(t, []byte("reply"), "gzip")
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || r.Method != "POST" || string(body) != "sent" || r.Header.Get("X-Input") != "GET" || r.Header.Get("Accept-Encoding") != "gzip" || r.Host != "aux.test:8080" {
			t.Errorf("unexpected script request: %s %s %q %v", r.Method, r.Host, body, err)
		}
		w.Header().Set("X-Reply", "routed")
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(wire)
	}))
	defer origin.Close()
	for _, phase := range []string{"request", "response"} {
		t.Run(phase, func(t *testing.T) {
			done := "$done({response:{body:data}})"
			if phase == "response" {
				done = "$done({body:data})"
			}
			rule := httpAPIScript(t, HTTPScript{Phase: phase, RequiresBody: phase == "response", MaxBodyBytes: 256,
				HTTPClient: &ScriptHTTPOptions{AllowedOrigins: []string{"http://aux.test:8080"}},
				Source: `$httpClient.post({url:'http://aux.test:8080/data',headers:{'X-Input':$request.method,'Accept-Encoding':'gzip'},body:'sent'},
					function(error,response,data) {
						if(error || response.status!==200 || response.headers['X-Reply']!=='routed') throw Error(error || 'response');
						` + done + `; throw Error('after done');
					});`})
			var dials atomic.Int32
			environment := scriptEnvironment{dial: func(ctx context.Context, address string) (net.Conn, error) {
				if address != "aux.test:8080" {
					t.Errorf("wrong route target %s", address)
				}
				dials.Add(1)
				return (&net.Dialer{}).DialContext(ctx, "tcp", origin.Listener.Addr().String())
			}}
			request, _ := http.NewRequest("GET", "http://intercepted.test/", nil)
			var response *http.Response
			if phase == "response" {
				response = localRewriteResponse(request, 200, make(http.Header), []byte("original"))
				defer response.Body.Close()
			}
			result, err := runHTTPScript(request, response, rule, "test", []byte("original"), environment, func(string) {})
			if err != nil || dials.Load() != 1 {
				t.Fatalf("HTTP script client: %+v %v", result, err)
			}
			body := result.body
			if phase == "request" {
				if result.response == nil {
					t.Fatal("missing mock")
				}
				body, err = io.ReadAll(result.response.Body)
				result.response.Body.Close()
			}
			if err != nil || string(body) != "reply" {
				t.Fatalf("lost callback result %q %v", body, err)
			}
			if processingBodies.used.Load() != 0 {
				t.Fatal("script retained its HTTP body budget")
			}
		})
	}
}

func TestHTTPClientDeniesUnconfiguredDestinationsAndHostOverrides(t *testing.T) {
	allowed := &ScriptHTTPOptions{AllowedOrigins: []string{"http://allowed.test:8080"}}
	for _, test := range []struct {
		options *ScriptHTTPOptions
		request string
	}{
		{&ScriptHTTPOptions{AllowedOrigins: []string{}}, `'http://allowed.test:8080/'`},
		{allowed, `'http://allowed.test/'`},
		{allowed, `'https://allowed.test:8080/'`},
		{allowed, `'http://sub.allowed.test:8080/'`},
		{allowed, `'http://allowed.test.evil:8080/'`},
		{allowed, `'http://allowed.test:8080@evil.test/'`},
		{allowed, `'file:///etc/passwd'`},
		{allowed, `{url:'http://allowed.test:8080/',headers:{Host:'evil.test:8080'}}`},
		{allowed, `{url:'http://allowed.test:8080/',headers:[{field:'Host',value:'allowed.test:8080'},{field:'Host',value:'evil.test:8080'}]}`},
		{allowed, `{url:'http://allowed.test:8080/',insecure:'true'}`},
	} {
		rule := httpAPIScript(t, HTTPScript{HTTPClient: test.options,
			Source: "$httpClient.get(" + test.request + ",function(error,response,data){if(!error || response!==null || data!==undefined) throw Error('allowed'); $done();});"})
		request, _ := http.NewRequest("GET", "http://intercepted.test/", nil)
		var dials atomic.Int32
		_, err := runHTTPScript(request, nil, rule, "test", nil, scriptEnvironment{dial: func(context.Context, string) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("unexpected dial")
		}}, func(string) {})
		if err != nil || dials.Load() != 0 {
			t.Fatalf("policy bypass for %s: %v (%d dials)", test.request, err, dials.Load())
		}
	}
}

func TestHTTPClientLimitsRedirectsBodiesAndRequests(t *testing.T) {
	var requests atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/large":
			io.WriteString(w, "123456789")
		case "/binary":
			w.Write([]byte{0xff})
		case "/redirect":
			w.Header().Set("Location", "http://forbidden.test/")
			w.WriteHeader(302)
			io.WriteString(w, "redirect")
		default:
			io.WriteString(w, "ok")
		}
	}))
	defer origin.Close()
	environment := scriptEnvironment{dial: func(ctx context.Context, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", origin.Listener.Addr().String())
	}}
	for _, test := range []struct {
		source   string
		requests int32
	}{
		{`$httpClient.get('http://aux.test/large',(e)=>{if(!e || !e.includes('max_body_bytes')) throw Error('size'); $done();});`, 1},
		{`$httpClient.get('http://aux.test/binary',(e)=>{if(!e || !e.includes('UTF-8')) throw Error('binary'); $done();});`, 1},
		{`$httpClient.post({url:'http://aux.test/',body:'123456789'},(e)=>{if(!e) throw Error('upload'); $done();});`, 0},
		{`$httpClient.get({url:'http://aux.test/redirect','auto-redirect':false},(e,r,d)=>{if(e || r.status!==302 || d!=='redirect') throw Error('redirect'); $done();});`, 1},
		{`$httpClient.get('http://aux.test/redirect',(e)=>{if(!e || !e.includes('allowed_origins')) throw Error('redirect restriction'); $done();});`, 1},
		{`let completed=0; for(let i=0;i<3;i++) $httpClient.get('http://aux.test/',(e)=>{if(!!e!==(i===2)) throw Error('request limit'); if(++completed===3) $done();});`, 2},
		{`for(let i=0;i<2;i++) $httpClient.get('http://denied.test/',(e)=>{if(!e) throw Error('origin');});
			$httpClient.get('http://aux.test/',(e)=>{if(!e || !e.includes('request limit')) throw Error('failed calls not counted'); $done();});`, 0},
	} {
		before := requests.Load()
		rule := httpAPIScript(t, HTTPScript{Source: test.source, MaxBodyBytes: 8,
			HTTPClient: &ScriptHTTPOptions{AllowedOrigins: []string{"http://aux.test"}, MaxRequests: 2, MaxBodyBytes: 8}})
		request, _ := http.NewRequest("GET", "http://intercepted.test/", nil)
		if _, err := runHTTPScript(request, nil, rule, "test", nil, environment, func(string) {}); err != nil {
			t.Fatal(err)
		}
		if received := requests.Load() - before; received != test.requests {
			t.Fatalf("expected %d requests, received %d: %s", test.requests, received, test.source)
		}
	}
}

func TestHTTPClientNeverFallsBackAndVerifiesTLS(t *testing.T) {
	var received atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		io.WriteString(w, "trusted")
	}))
	defer origin.Close()
	for _, mode := range []string{"trusted", "untrusted", "missing-route", "failed-route"} {
		expected := "true"
		if mode == "trusted" {
			expected = "false"
		}
		rule := httpAPIScript(t, HTTPScript{Argument: origin.URL, HTTPClient: &ScriptHTTPOptions{AllowedOrigins: []string{origin.URL}},
			Source: "$httpClient.get($argument,(e,r,d)=>{if(!!e!==" + expected + ") throw Error('route or trust'); if(!e && d!=='trusted') throw Error('body'); $done();});"})
		roots := x509.NewCertPool()
		if mode != "untrusted" {
			roots.AddCert(origin.Certificate())
		}
		environment := scriptEnvironment{roots: roots}
		if mode != "missing-route" {
			environment.dial = func(ctx context.Context, address string) (net.Conn, error) {
				if mode == "failed-route" {
					return nil, errors.New("route rejected")
				}
				return (&net.Dialer{}).DialContext(ctx, "tcp", address)
			}
		}
		request, _ := http.NewRequest("GET", "http://intercepted.test/", nil)
		if _, err := runHTTPScript(request, nil, rule, "test", nil, environment, func(string) {}); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
	}
	if received.Load() != 1 {
		t.Fatal("client bypassed the route or TLS verification")
	}
}

func TestHTTPClientCancellationReleasesResources(t *testing.T) {
	started := make(chan struct{}, 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer origin.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rule := httpAPIScript(t, HTTPScript{HTTPClient: &ScriptHTTPOptions{AllowedOrigins: []string{"http://aux.test"}},
		Source: `$httpClient.get('http://aux.test/',()=>{$done();});`})
	request, _ := http.NewRequestWithContext(ctx, "GET", "http://intercepted.test/", nil)
	finished := make(chan error, 1)
	go func() {
		_, err := runHTTPScript(request, nil, rule, "test", nil, scriptEnvironment{dial: func(ctx context.Context, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", origin.Listener.Addr().String())
		}}, func(string) {})
		finished <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("script HTTP did not start")
	}
	cancel()
	select {
	case err := <-finished:
		if err == nil {
			t.Fatal("cancelled HTTP was successful")
		}
	case <-time.After(time.Second):
		t.Fatal("HTTP cancellation did not stop the script")
	}
	if httpScriptsRunning.Load() != 0 || processingBodies.used.Load() != 0 {
		t.Fatal("HTTP cancellation retained interpreter or body capacity")
	}
}

func TestHeaderOnlyScriptHTTPDoesNotUseFormerGlobalBodyQuota(t *testing.T) {
	const previousBudget = 384 * 1024 * 1024
	lease := processingBodies.acquire(previousBudget)
	if lease == nil {
		t.Fatal("failed to reserve bookkeeping sample")
	}
	defer lease.release()
	rule := httpAPIScript(t, HTTPScript{Phase: "response", HTTPClient: &ScriptHTTPOptions{AllowedOrigins: []string{"http://aux.test"}},
		Source: `$httpClient.get('http://aux.test/',(e)=>{if(!e || !e.includes('routed')) throw Error('request was skipped'); $done();});`})
	request, _ := http.NewRequest("GET", "http://intercepted.test/", nil)
	response := localRewriteResponse(request, 200, make(http.Header), nil)
	defer response.Body.Close()
	var dials atomic.Int32
	_, err := runHTTPScript(request, response, rule, "test", nil, scriptEnvironment{dial: func(context.Context, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("routed test failure")
	}}, func(string) {})
	if err != nil || dials.Load() != 1 || processingBodies.used.Load() != previousBudget {
		t.Fatalf("former global quota skipped script HTTP or leaked work: %v", err)
	}
}

func TestHTTPScriptEmptyBodyChainingAndSurgeAPIs(t *testing.T) {
	t.Run("empty body is string or empty Uint8Array", func(t *testing.T) {
		for _, binary := range []bool{false, true} {
			check := `if($request.body !== '') throw Error('expected empty string'); $done();`
			if binary {
				check = `if(!($request.body instanceof Uint8Array) || $request.body.length !== 0) throw Error('expected empty Uint8Array'); $done();`
			}
			rule := httpAPIScript(t, HTTPScript{Phase: "request", RequiresBody: true, BinaryBody: binary, Source: check})
			req, _ := http.NewRequest("POST", "http://example.test/empty", nil)
			if _, err := runHTTPScript(req, nil, rule, "id1", nil, scriptEnvironment{}, func(string) {}); err != nil {
				t.Fatalf("request empty body binary=%v: %v", binary, err)
			}
			respCheck := strings.ReplaceAll(check, "$request.body", "$response.body")
			respRule := httpAPIScript(t, HTTPScript{Phase: "response", RequiresBody: true, BinaryBody: binary, Source: respCheck})
			resp := localRewriteResponse(req, 200, make(http.Header), nil)
			defer resp.Body.Close()
			if _, err := runHTTPScript(req, resp, respRule, "id2", nil, scriptEnvironment{}, func(string) {}); err != nil {
				t.Fatalf("response empty body binary=%v: %v", binary, err)
			}
		}
	})

	t.Run("multiple HTTP scripts chain in order", func(t *testing.T) {
		encoded, _ := json.Marshal(ScriptsConfig{HTTP: []HTTPScript{
			{RewriteMatch: RewriteMatch{Pattern: "."}, Phase: "request", RequiresBody: true, Source: `$done({url:'http://second.test/chained', headers:{'X-First':'1'}, body:$request.body+'+1'});`},
			{RewriteMatch: RewriteMatch{Pattern: "."}, Phase: "request", RequiresBody: true, Source: `if($request.headers['X-First']!=='1' || $request.body!=='init+1') throw Error('chain lost'); $done({headers:{'X-First':'1','X-Second':'2'}, body:$request.body+'+2'});`},
			{RewriteMatch: RewriteMatch{Pattern: "."}, Phase: "response", RequiresBody: true, Source: `$done({headers:{'X-R1':'a'}, body:$response.body+'-a'});`},
			{RewriteMatch: RewriteMatch{Pattern: "."}, Phase: "response", RequiresBody: true, Source: `if($response.headers['X-R1']!=='a' || $response.body!=='orig-a') throw Error('resp chain lost'); $done({status:201, headers:{'X-R1':'a','X-R2':'b'}, body:$response.body+'-b'});`},
		}})
		scripts := scriptProgram(t, string(encoded))
		program := &httpProgram{RewriteProgram: &RewriteProgram{}, scripts: scripts}
		req, _ := http.NewRequest("POST", "http://first.test/start", strings.NewReader("init"))
		if local, err := program.request(req, "c1", req.URL.String(), func(string) {}); err != nil || local != nil {
			t.Fatalf("chained request failed: %v %v", local, err)
		}
		if req.Host != "second.test" || req.Header.Get("X-Second") != "2" {
			t.Fatalf("chained request state wrong: host=%q headers=%v", req.Host, req.Header)
		}
		reqBody, _ := io.ReadAll(req.Body)
		req.Body.Close()
		if string(reqBody) != "init+1+2" {
			t.Fatalf("chained request body=%q", reqBody)
		}
		resp := localRewriteResponse(req, 200, make(http.Header), []byte("orig"))
		if err := program.response(req, resp, "c1", req.URL.String(), func(string) {}); err != nil {
			resp.Body.Close()
			t.Fatalf("chained response failed: %v", err)
		}
		respBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 201 || resp.Header.Get("X-R2") != "b" || string(respBody) != "orig-a-b" {
			t.Fatalf("chained response wrong: %d %v %q", resp.StatusCode, resp.Header, respBody)
		}
	})

	t.Run("environment notification network and event data", func(t *testing.T) {
		var gotTitle, gotSub, gotBody, gotURL string
		SetScriptNotifier(func(title, subtitle, body, link string) {
			gotTitle, gotSub, gotBody, gotURL = title, subtitle, body, link
		})
		defer SetScriptNotifier(nil)
		env := scriptEnvironment{network: func() ScriptNetworkSnapshot {
			return ScriptNetworkSnapshot{Interface: "wlan0", Type: "wifi", SSID: "Office", V4Primary: "192.168.1.5", V4Router: "192.168.1.1", DNS: []string{"1.1.1.1"}}
		}}
		encoded, _ := json.Marshal(ScriptsConfig{Event: []EventScript{{
			Name: "net", Event: ScriptEventNetworkChanged,
			Source: `if($environment.system!=='Android' || !$environment.language) throw Error('env');
				if($network.wifi.ssid!=='Office' || $network.v4.primaryAddress!=='192.168.1.5' || $event.data.type!=='wifi') throw Error('network');
				$notification.post('Title','Sub','Body',{url:'https://example.test'});
				$done({ssid:$network.wifi.ssid});`,
		}}})
		program := scriptProgram(t, string(encoded))
		out, err := runTaskScript(context.Background(), program.event[0], 0, env, true)
		if err != nil || out.Result != `{"ssid":"Office"}` {
			t.Fatalf("event script failed: %+v %v", out, err)
		}
		if gotTitle != "Title" || gotSub != "Sub" || gotBody != "Body" || gotURL != "https://example.test" {
			t.Fatalf("notification mismatch: %q %q %q %q", gotTitle, gotSub, gotBody, gotURL)
		}
	})
}
