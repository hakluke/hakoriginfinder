package main

import (
        "bufio"
        "crypto/tls"
        "errors"
        "flag"
        "fmt"
        "io/ioutil"
        "log"
        "net"
        "net/http"
        "net/url"
        "os"
        "strconv"
        "strings"
        "sync"
        "time"
)

// Levenshtein distance calculator, from https://www.golangprograms.com/golang-program-for-implementation-of-levenshtein-distance.html
func levenshtein(str1, str2 []rune) int {
        s1len := len(str1)
        s2len := len(str2)
        column := make([]int, len(str1)+1)

        for y := 1; y <= s1len; y++ {
                column[y] = y
        }
        for x := 1; x <= s2len; x++ {
                column[0] = x
                lastkey := x - 1
                for y := 1; y <= s1len; y++ {
                        oldkey := column[y]
                        var incr int
                        if str1[y-1] != str2[x-1] {
                                incr = 1
                        }

                        column[y] = minimum(column[y]+1, column[y-1]+1, lastkey+incr)
                        lastkey = oldkey
                }
        }
        return column[s1len]
}

// required for levenshtein function
func minimum(a, b, c int) int {
        if a < b {
                if a < c {
                        return a
                }
        } else {
                if b < c {
                        return b
                }
        }
        return c
}

const maxRedirects = 10

// pathWithQuery returns the path and query string for URL construction.
func pathWithQuery(u *url.URL) string {
        if u.RawQuery == "" {
                return u.Path
        }
        return u.Path + "?" + u.RawQuery
}

// formatCandidateURL builds the probe URL for a candidate IP.
// IPv6 addresses are bracketed on a local copy so later scheme/port
// iterations do not accumulate extra brackets.
func formatCandidateURL(scheme, ip, port, pathQuery string) string {
        return scheme + "://" + net.JoinHostPort(ip, port) + pathQuery
}

func closeResponse(resp *http.Response) {
        if resp != nil && resp.Body != nil {
                resp.Body.Close()
        }
}

func targetURL(u *url.URL) string {
        return u.Scheme + "://" + u.Host + pathWithQuery(u)
}

func usableRedirectURL(resp *http.Response) (*url.URL, error) {
        if resp == nil {
                return nil, errors.New("redirect with no usable Location")
        }
        next, err := resp.Location()
        if err != nil || next == nil || next.Scheme == "" || next.Host == "" {
                if err == nil {
                        err = errors.New("missing Location")
                }
                return nil, fmt.Errorf("redirect with no usable Location: %w", err)
        }
        return next, nil
}

// fetchOriginal retrieves the target URL and follows redirects.
// Redirect bodies are closed. The caller must close the returned response body.
func fetchOriginal(client *http.Client, redirectErr error, u *url.URL) (*http.Response, *url.URL, error) {
        current := u
        resp, err := client.Get(targetURL(current))
        followed := 0
        for errors.Is(err, redirectErr) {
                if followed >= maxRedirects {
                        closeResponse(resp)
                        return nil, current, fmt.Errorf("too many redirects (max %d)", maxRedirects)
                }
                if resp == nil {
                        return nil, current, err
                }
                next, locErr := usableRedirectURL(resp)
                status := resp.StatusCode
                closeResponse(resp)
                if locErr != nil {
                        return nil, current, locErr
                }
                fmt.Println("Redirect", status, "to:", next)
                current = next
                followed++
                resp, err = client.Get(targetURL(current))
        }
        return resp, current, err
}

// Make HTTP request, check response
func worker(ips <-chan string, resChan chan<- string, wg *sync.WaitGroup, client *http.Client, u *url.URL, ogBody string, threshold int, ports []string) {
        defer wg.Done()
        for ip := range ips {
                // http and https schemes
                schemes := []string{"http", "https"}
                for _, scheme := range schemes {
                        for _, port := range ports {

                                // Create ip URL
                                ipUrl := formatCandidateURL(scheme, ip, port, pathWithQuery(u))

                                // Create a request
                                req, err := http.NewRequest("GET", ipUrl, nil)
                                if err != nil {
                                        fmt.Println("Error sending HTTP request", err)
                                        continue
                                }

                                // Add the custom host header to the request (can be host:port)
                                req.Host = u.Host

                                // Do the request
                                resp, err := client.Do(req)
                                if err != nil {
                                        // Redirects are skipped here silently as errors
                                        // due to CheckRedirect
                                        closeResponse(resp)
                                        continue
                                }

                                body, err := ioutil.ReadAll(resp.Body)
                                closeResponse(resp)
                                if err != nil {
                                        fmt.Println("Error: ", err)
                                        continue
                                }
                                text := string(body)

                                lev := levenshtein([]rune(text), []rune(ogBody))

                                if lev <= threshold {
                                        resChan <- "MATCH " + ipUrl + " " + strconv.Itoa(lev)
                                } else {
                                        resChan <- "NOMATCH " + ipUrl + " " + strconv.Itoa(lev)

                                }
                        }
                }
        }
}

func main() {

        // Set up CLI flags
        workers := flag.Int("t", 32, "numbers of threads")
        threshold := flag.Int("l", 5, "levenshtein threshold, higher means more lenient")
        hostname := flag.String("h", "", "scheme://host[:port]/url of site, e.g. https://www.hakluke.com:443/blog")
        scanPorts := flag.String("p", "80,443", "comma separated ports to scan for IP addresses given via stdin, e.g. 80,443,8000,8080,8443")
        flag.Parse()

        // Sanity check, print usage if no hostname specified
        u, urlerror := url.Parse(*hostname)
        if urlerror != nil || *hostname == "" {
                fmt.Println("A list of IP addresses must be provided via stdin, along with an host/URL of the website you are trying to find the origin of.\n\nE.g. prips 1.1.1.0/24 | hakoriginfinder -h https://www.hakluke.com\n\nOptions:")
                flag.PrintDefaults()
                os.Exit(2)
        }

        // Handle ports argument
        ports := strings.Split(*scanPorts, ",")

        // IP addresses are provided via stdin
        scanner := bufio.NewScanner(os.Stdin)

        // this channel will contain the ip addresses from stdin
        ips := make(chan string)

        // this is the channel used to push a response to
        resChan := make(chan string)

        // this channel indicates when the jobs are done
        done := make(chan struct{})

        // Set up Transport (disable SSL verification)
        transport := &http.Transport{
                TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
        }

        // Set up HTTP client
        var RedirectAttemptedError = errors.New("redirect")
        var client = &http.Client{
                Timeout:   time.Second * 5,
                Transport: transport,
                CheckRedirect: func(req *http.Request, via []*http.Request) error {
                        return RedirectAttemptedError
                },
        }

        // Get original URL
        resp, finalURL, err := fetchOriginal(client, RedirectAttemptedError, u)
        // Handle any error
        if err != nil {
                closeResponse(resp)
                log.Println("Error getting original URL:", err)
                os.Exit(2)
        }
        u = finalURL

        // Read the response
        body, err := ioutil.ReadAll(resp.Body)
        closeResponse(resp)
        if err != nil {
                log.Fatal("Error reading HTTP response from original host.", err)
        }

        // Convert body to string
        ogBody := string(body)

        // Set TLS ServerName (SNI) to the target hostname so that HTTPS
        // requests to candidate IPs present the correct SNI value. Without
        // this, servers that route by SNI would not recognise the request.
        transport.TLSClientConfig.ServerName = u.Hostname()

        // Set up waitgroup
        var wg sync.WaitGroup
        wg.Add(*workers)

        // Wait for workers to be done, then close the "done" channel
        go func() {
                wg.Wait()
                close(done)
        }()

        // Fire up workers
        for i := 0; i < *workers; i++ {
                go worker(ips, resChan, &wg, client, u, ogBody, *threshold, ports)
        }

        // Add ips from stdin to ips channel
        go func() {
                for scanner.Scan() {
                        ips <- scanner.Text()
                }
                if err := scanner.Err(); err != nil {
                        log.Println(err)
                }
                close(ips)
        }()

        // print responses from response channel, or finish
        for {
                select {
                case <-done:
                        return
                case res := <-resChan:
                        // print results
                        fmt.Println(res)
                }
        }
}
