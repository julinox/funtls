package main

import (
	"bufio"
	"fmt"
	"net"
	"strings"

	"github.com/julinox/funtls/server"
	pki "github.com/julinox/funtls/tlssl/certpki"
)

func main() {

	lg := server.InitDefaultLogger()
	srv, err := server.FunTLServe(&server.FunTLSCfg{
		Logger: lg,
		Certos: []*pki.CertPath{
			{
				ChainPath: "your-cert1.pem",
				KeyPath:   "your-cert1-key.pem",
			},
			{
				ChainPath: "your-cert2.pem",
				KeyPath:   "your-cert2-key.pem",
			},
		},

		//ForceSuite: 0x009E,
		//DisableETM: true,
		//BypassEKU: true,
	})

	if err != nil {
		lg.Error(err)
		return
	}

	hearit, err := srv.Accept()
	if err != nil {
		return
	}

	fakeWebServer(hearit)
}

func fakeWebServer(conn net.Conn) {

	defer conn.Close()
	reader := bufio.NewReader(conn)

	// Read "request" line (ej: GET / HTTP/1.1)
	line, err := reader.ReadString('\n')
	if err != nil {
		fmt.Printf("request read fail: %s\n", err)
		return
	}
	if !strings.HasPrefix(line, "GET ") {
		fmt.Println("I was waiting a GET")
		return
	}

	// Read and discard headers
	for {
		h, err := reader.ReadString('\n')
		if err != nil || h == "\r\n" {
			break
		}
	}

	// One-line response
	body := []byte("<html><body><h1>FunTLS alive</h1></body></html>")
	_, err = conn.Write([]byte("HTTP/1.1 200 OK\r\n" +
		"Content-Type: text/html\r\n" +
		fmt.Sprintf("Content-Length: %d\r\n", len(body)) +
		"Connection: close\r\n" +
		"\r\n"))
	if err != nil {
		return
	}

	conn.Write(body)
}
