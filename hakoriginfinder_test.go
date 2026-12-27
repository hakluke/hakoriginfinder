package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestFormatCandidateURLIPv6DoesNotAccumulateBrackets(t *testing.T) {
	ip := "2001:db8::1"
	schemes := []string{"http", "https"}
	ports := []string{"80", "443"}

	var got []string
	for _, scheme := range schemes {
		for _, port := range ports {
			got = append(got, formatCandidateURL(scheme, ip, port, "/"))
		}
	}

	want := []string{
		"http://[2001:db8::1]:80/",
		"http://[2001:db8::1]:443/",
		"https://[2001:db8::1]:80/",
		"https://[2001:db8::1]:443/",
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("iteration %d: got %q, want %q", i, got[i], want[i])
		}
		if strings.Contains(got[i], "[[") {
			t.Errorf("iteration %d: extra brackets in %q", i, got[i])
		}
	}
}

func TestFormatCandidateURLIPv4(t *testing.T) {
	got := formatCandidateURL("https", "1.2.3.4", "443", "/blog")
	want := "https://1.2.3.4:443/blog"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestPathWithQuery(t *testing.T) {
	u, err := url.Parse("https://example.com/search?q=origin&x=1")
	if err != nil {
		t.Fatal(err)
	}
	if got := pathWithQuery(u); got != "/search?q=origin&x=1" {
		t.Fatalf("got %q, want %q", got, "/search?q=origin&x=1")
	}

	u, err = url.Parse("https://example.com/search")
	if err != nil {
		t.Fatal(err)
	}
	if got := pathWithQuery(u); got != "/search" {
		t.Fatalf("got %q, want %q", got, "/search")
	}
}

func TestFetchOriginalPreservesQueryString(t *testing.T) {
	var seen []string
	mux := http.NewServeMux()
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.RequestURI())
		http.Redirect(w, r, "/next?keep=1", http.StatusFound)
	})
	mux.HandleFunc("/next", func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.RequestURI())
		fmt.Fprint(w, "ok")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client, redirectErr := testClient()
	u, err := url.Parse(srv.URL + "/start?init=1")
	if err != nil {
		t.Fatal(err)
	}

	resp, finalURL, err := fetchOriginal(client, redirectErr, u)
	if err != nil {
		t.Fatalf("fetchOriginal: %v", err)
	}
	defer closeResponse(resp)

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "ok" {
		t.Fatalf("body %q, want %q", body, "ok")
	}
	if finalURL.RawQuery != "keep=1" {
		t.Fatalf("final query %q, want keep=1", finalURL.RawQuery)
	}
	if len(seen) != 2 || seen[0] != "/start?init=1" || seen[1] != "/next?keep=1" {
		t.Fatalf("requested URIs %v, want [/start?init=1 /next?keep=1]", seen)
	}
}

func TestFetchOriginalMissingLocationDoesNotPanic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	client, redirectErr := testClient()
	u, err := url.Parse(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}

	resp, _, err := fetchOriginal(client, redirectErr, u)
	closeResponse(resp)
	if err != nil {
		t.Fatalf("unexpected error for 302 without Location: %v", err)
	}
	if resp == nil {
		t.Fatal("expected a response")
	}
}

func TestUsableRedirectURLMissingLocation(t *testing.T) {
	resp := &http.Response{
		StatusCode: http.StatusFound,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("")),
	}
	next, err := usableRedirectURL(resp)
	if err == nil {
		t.Fatal("expected error for missing Location")
	}
	if next != nil {
		t.Fatalf("got URL %v, want nil", next)
	}
	if !strings.Contains(err.Error(), "no usable Location") {
		t.Fatalf("got error %v, want missing Location error", err)
	}

	if _, err := usableRedirectURL(nil); err == nil {
		t.Fatal("expected error for nil response")
	}
}

func TestFetchOriginalRedirectLoop(t *testing.T) {
	var hits int32
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		http.Redirect(w, r, "/b", http.StatusFound)
	})
	mux.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		http.Redirect(w, r, "/a", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client, redirectErr := testClient()
	u, err := url.Parse(srv.URL + "/a")
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		resp, _, err := fetchOriginal(client, redirectErr, u)
		closeResponse(resp)
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected error for redirect loop")
		}
		if !strings.Contains(err.Error(), "too many redirects") {
			t.Fatalf("got error %v, want too many redirects", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("fetchOriginal did not return; redirect loop was unbounded")
	}

	if got := atomic.LoadInt32(&hits); got > int32(maxRedirects+1) {
		t.Fatalf("made %d requests, cap allows %d", got, maxRedirects+1)
	}
}

func TestWorkerClosesResponseBodies(t *testing.T) {
	var open int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello origin")
	}))
	defer srv.Close()

	base, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &closeCountTransport{
			base: http.DefaultTransport,
			open: &open,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return errors.New("redirect")
		},
	}

	hostURL, err := url.Parse("http://example.com/")
	if err != nil {
		t.Fatal(err)
	}

	ips := make(chan string, 1)
	resChan := make(chan string, 4)
	var wg sync.WaitGroup
	wg.Add(1)
	go worker(ips, resChan, &wg, client, hostURL, "hello origin", 5, []string{base.Port()})
	ips <- base.Hostname()
	close(ips)
	wg.Wait()
	close(resChan)

	var results []string
	for res := range resChan {
		results = append(results, res)
	}
	if len(results) == 0 {
		t.Fatal("expected worker results")
	}
	if got := atomic.LoadInt32(&open); got != 0 {
		t.Fatalf("%d response bodies still open after worker finished", got)
	}
}

func TestFetchOriginalClosesRedirectBodies(t *testing.T) {
	var open int32
	mux := http.NewServeMux()
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/done", http.StatusFound)
	})
	mux.HandleFunc("/done", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	redirectErr := errors.New("redirect")
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &closeCountTransport{
			base: http.DefaultTransport,
			open: &open,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return redirectErr
		},
	}

	u, err := url.Parse(srv.URL + "/start")
	if err != nil {
		t.Fatal(err)
	}
	resp, _, err := fetchOriginal(client, redirectErr, u)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatal(err)
	}
	closeResponse(resp)
	if got := atomic.LoadInt32(&open); got != 0 {
		t.Fatalf("%d response bodies still open after fetchOriginal", got)
	}
}

type closeCountTransport struct {
	base http.RoundTripper
	open *int32
}

func (t *closeCountTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if resp != nil && resp.Body != nil {
		atomic.AddInt32(t.open, 1)
		resp.Body = &countCloseBody{ReadCloser: resp.Body, open: t.open}
	}
	return resp, err
}

type countCloseBody struct {
	io.ReadCloser
	open   *int32
	closed int32
}

func (b *countCloseBody) Close() error {
	if atomic.CompareAndSwapInt32(&b.closed, 0, 1) {
		atomic.AddInt32(b.open, -1)
	}
	return b.ReadCloser.Close()
}

func testClient() (*http.Client, error) {
	redirectErr := errors.New("redirect")
	return &http.Client{
		Timeout: 2 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return redirectErr
		},
	}, redirectErr
}
