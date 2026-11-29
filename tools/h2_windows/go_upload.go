// The Go peer of tools/h2_windows.sh (decision 179 as amended, design §8 step 84): Go's net/http
// posts a file over h2 with its defaults, and judges the server's chain with the CA bundle.
//
//	go_upload <url> <ca-bundle> <file>
//
// It prints the response's protocol and status, as `HTTP/2.0 200`.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: go_upload <url> <ca-bundle> <file>")
		os.Exit(2)
	}
	bundle, err := os.ReadFile(os.Args[2])
	if err != nil {
		fail(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(bundle) {
		fail(fmt.Errorf("no certificate in %s", os.Args[2]))
	}
	file, err := os.Open(os.Args[3])
	if err != nil {
		fail(err)
	}
	defer file.Close()
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, ForceAttemptHTTP2: true}
	response, err := (&http.Client{Transport: transport}).Post(os.Args[1], "application/octet-stream", file)
	if err != nil {
		fail(err)
	}
	defer response.Body.Close()
	if _, err := io.Copy(io.Discard, response.Body); err != nil {
		fail(err)
	}
	fmt.Println(response.Proto, response.StatusCode)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "go_upload:", err)
	os.Exit(1)
}
