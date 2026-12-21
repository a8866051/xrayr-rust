package main

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	_ "github.com/XrayR-project/XrayR/cmd/distro/all"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"

	u "github.com/refraction-networking/utls"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"

	xtls "github.com/xtls/xray-core/transport/internet/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"

	"time"
)

type T struct{}

func (T) Fatal(a ...any) { panic(fmt.Sprint(a...)) }
func (T) Log(a ...any)   { fmt.Println(a...) }
func main() {
	t := T{}
	body := strings.Repeat("vision", 65536)
	upload := strings.Repeat("upload", 4096)
	getOnly := os.Getenv("TEST_GET") == "1"
	if getOnly {
		upload = ""
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			data, err := io.ReadAll(r.Body)
			if err != nil || string(data) != upload {
				http.Error(w, "bad upload", 400)
				return
			}
		}
		io.WriteString(w, body)
	})
	site := httptest.NewUnstartedServer(handler)
	site.EnableHTTP2 = true
	site.StartTLS()
	defer site.Close()
	httpSite := httptest.NewServer(handler)
	defer httpSite.Close()
	binary := os.Getenv("TEST_BINARY") == "1"
	reserve, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		panic(e)
	}
	nodePort := reserve.Addr().(*net.TCPAddr).Port
	defer reserve.Close()
	key, e := ecdh.X25519().NewPrivateKey([]byte("0123456789abcdef0123456789abcdef"))
	if e != nil {
		panic(e)
	}
	enc := base64.RawURLEncoding.EncodeToString
	id := "d5ce44f4-3262-4819-92b4-daf6a34d77bf"
	var traffic, online, rulesSeen, heartbeat atomic.Bool
	var currentPort atomic.Int64
	currentPort.Store(int64(nodePort))
	hot := binary && os.Getenv("TEST_LIMIT") != "1"
	var upTotal, downTotal atomic.Int64
	rate := 0
	if os.Getenv("TEST_LIMIT") == "1" {
		rate = 8
	}
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if (r.URL.Path != "/mod_mu/nodes/9/info" && r.URL.Path != "/mod_mu/func/detect_rules" && q.Get("node_id") != "9") || q.Get("key") != "demo" || q.Get("muKey") != "demo" {
			http.Error(w, "query", 400)
			return
		}
		switch r.URL.Path {
		case "/mod_mu/func/detect_rules":
			rulesSeen.Store(true)
			fmt.Fprint(w, `{"ret":1,"data":[{"id":7,"regex":"^tcp:blocked[.]invalid:"}]}`)
			return
		case "/mod_mu/nodes/9/info":
			if r.Method == "POST" {
				var info struct{ Load, Uptime string }
				if json.NewDecoder(r.Body).Decode(&info) != nil || len(strings.Fields(info.Load)) != 3 || info.Uptime == "" {
					http.Error(w, "bad heartbeat", 400)
					return
				}
				heartbeat.Store(true)
				fmt.Fprint(w, `{"ret":1}`)
				return
			}
			if binary && !hot {
				fmt.Fprintf(w, `{"ret":1,"data":{"version":"2021.11.0","custom_config":{"offset_port_node":"%d","network":"tcp"}}}`, currentPort.Load())
				return
			}
			fmt.Fprintf(w, `{"ret":1,"data":{"server":"localhost;%d;0;tcp;tls;"}}`, currentPort.Load())
			return
		case "/mod_mu/users":
			if !binary && online.Load() {
				fmt.Fprint(w, `{"ret":1,"data":[]}`)
			} else {
				fmt.Fprintf(w, `{"ret":1,"data":[{"uuid":"%s","id":42,"node_iplimit":1,"node_speedlimit":%d}]}`, id, rate)
			}
			return
		case "/mod_mu/users/traffic", "/mod_mu/users/aliveip":
			var d struct {
				Data []struct {
					UID  int `json:"user_id"`
					U, D int
					IP   string
				}
			}
			if json.NewDecoder(r.Body).Decode(&d) != nil || len(d.Data) != 1 || d.Data[0].UID != 42 {
				http.Error(w, "bad report", 400)
				return
			}
			v := d.Data[0]
			if strings.HasSuffix(r.URL.Path, "traffic") {
				u, d := upTotal.Add(int64(v.U)), downTotal.Add(int64(v.D))
				traffic.Store(u > 0 && u >= int64(6*len(upload)) && d >= int64(6*len(body)))
				fmt.Println("traffic", v.U, v.D)
			} else {
				online.Store(v.IP == "192.0.2.1")
			}
		default:
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `{"ret":1}`)
	}))
	defer panel.Close()
	child := exec.Command(os.Args[1], site.Listener.Addr().String(), panel.URL)
	if binary {
		template, err := os.ReadFile("example.yml")
		if err != nil {
			panic(err)
		}
		yaml := strings.NewReplacer("http://127.0.0.1:1", panel.URL, "ControllerConfig:", "ControllerConfig:\n      ListenIP: 127.0.0.1", "example.com:443", site.Listener.Addr().String()).Replace(string(template))
		if hot {
			yaml = strings.Replace(yaml, "ControllerConfig:", "ControllerConfig:\n      UpdatePeriodic: 1", 1)
		}
		temp, err := os.MkdirTemp("", "node-")
		if err != nil {
			panic(err)
		}
		defer os.RemoveAll(temp)
		file := temp + "/config.yml"
		if err = os.WriteFile(file, []byte(yaml), 0600); err != nil {
			panic(err)
		}
		child = exec.Command(os.Args[1], "--config", file)
		reserve.Close()
		if baseline := os.Getenv("TEST_BASELINE"); baseline != "" {
			verifyBaseline(baseline, file, nodePort, site, id, enc(key.PublicKey().Bytes()), body)
			after, err := os.ReadFile(file)
			if err != nil || string(after) != yaml {
				panic("config changed")
			}
			rulesSeen.Store(false)
			traffic.Store(false)
			online.Store(false)
			upTotal.Store(0)
			downTotal.Store(0)
		}
	}
	child.Stderr = os.Stderr
	stdout, e := child.StdoutPipe()
	if e != nil {
		panic(e)
	}
	if e = child.Start(); e != nil {
		panic(e)
	}
	defer child.Process.Kill()
	line, e := bufio.NewReader(stdout).ReadString(10)
	if e != nil {
		panic(e)
	}
	port, e := strconv.Atoi(strings.TrimSpace(line))
	if e != nil {
		panic(e)
	}
	backend := fmt.Sprintf("127.0.0.1:%d", port)
	edge, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		panic(e)
	}
	defer edge.Close()
	port = edge.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			client, err := edge.Accept()
			if err != nil {
				return
			}
			go func(a net.Conn) {
				defer a.Close()
				b, err := net.Dial("tcp", backend)
				if err != nil {
					return
				}
				defer b.Close()
				fmt.Fprintf(b, "PROXY TCP4 192.0.2.1 127.0.0.1 12345 443\r\n")
				go func() { io.Copy(b, a); b.(*net.TCPConn).CloseWrite() }()
				io.Copy(a, b)
			}(client)
		}
	}()
	var wg sync.WaitGroup
	gate := make(chan struct{})
	for _, fp := range []string{"hellochrome_120", "chrome"} {
		a, b := net.Pipe()
		probe := u.UClient(a, &u.Config{ServerName: "example.com"}, *xtls.GetFingerprint(fp))
		if err := probe.BuildHandshakeState(); err != nil {
			t.Fatal(err)
		}
		x, pq := false, false
		for _, k := range probe.HandshakeState.Hello.KeyShares {
			x = x || k.Group == u.X25519
			pq = pq || k.Group == u.X25519MLKEM768
		}
		a.Close()
		b.Close()
		if !x || pq != (fp == "chrome") {
			t.Fatal(fp, x, pq)
		}
		t.Log("fingerprint", fp, "X25519", x, "X25519MLKEM768", pq, "port", port)
		cfg := fmt.Sprintf(`{"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":%d,"id":"%s","encryption":"none","flow":"xtls-rprx-vision"},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"example.com","fingerprint":"%s","shortId":"abcd","password":"%s"}}}]}`, port, id, fp, enc(key.PublicKey().Bytes()))
		client, e := core.StartInstance("json", []byte(cfg))
		if e != nil {
			t.Fatal(e)
		}
		defer client.Close()
		if binary {
			echo, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				panic(err)
			}
			defer echo.Close()
			go func() {
				var buf [4096]byte
				for {
					n, a, e := echo.ReadFrom(buf[:])
					if e != nil {
						return
					}
					echo.WriteTo(buf[:n], a)
				}
			}()
			dest, err := xnet.ParseDestination("udp:" + echo.LocalAddr().String())
			if err != nil {
				panic(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			stream, err := core.Dial(ctx, client, dest)
			if err != nil {
				panic(err)
			}
			deadline := time.AfterFunc(8*time.Second, func() { stream.Close() })
			for _, size := range []int{32, 1200, 99} {
				msg := strings.Repeat("x", size)
				if _, err = stream.Write([]byte(msg)); err != nil {
					panic(err)
				}
				buf := make([]byte, 2048)
				n, err := stream.Read(buf)
				if err != nil || string(buf[:n]) != msg {
					t.Fatal("XUDP", n, err)
				}
			}
			deadline.Stop()
			stream.Close()
			fmt.Println("PASS XUDP", fp)
		}
		tr := &http.Transport{DisableKeepAlives: true, ExpectContinueTimeout: 3 * time.Second, TLSClientConfig: &tls.Config{RootCAs: site.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, MinVersion: tls.VersionTLS13}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dest, err := xnet.ParseDestination("tcp:" + addr)
			if err != nil {
				return nil, err
			}
			return core.Dial(ctx, client, dest)
		}}
		h := http.Client{Transport: tr, Timeout: 20 * time.Second}
		for i := 0; i < 3; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-gate
				url := site.URL
				if binary && i == 0 {
					url = httpSite.URL
				}
				req, err := http.NewRequest("POST", url, strings.NewReader(upload))
				if err != nil {
					t.Fatal(err)
				}
				if getOnly {
					req.Method = "GET"
				} else {
					req.Header.Set("Expect", "100-continue")
				}
				resp, err := h.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				b, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil || string(b) != body {
					t.Fatal(len(b), err)
				}
			}()
		}
	}
	if binary {
		tr := site.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig.ServerName = "example.com"
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return net.Dial("tcp", edge.Addr().String())
		}
		direct := http.Client{Transport: tr, Timeout: 10 * time.Second}
		resp, err := direct.Get(site.URL)
		if err != nil {
			panic(err)
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		tr.CloseIdleConnections()
		if err != nil || string(data) != body {
			panic("fallback")
		}
		fmt.Println("PASS ordinary TLS fallback")
	}
	start := time.Now()
	close(gate)
	wg.Wait()
	if binary {
		if !rulesSeen.Load() {
			panic("rules not loaded")
		}
		if hot {
			existing, err := net.Dial("tcp", backend)
			if err != nil {
				panic(err)
			}
			defer existing.Close()
			existing.SetDeadline(time.Now().Add(8 * time.Second))
			fmt.Fprint(existing, "PROXY TCP4 192.0.2.1 127.0.0.1 12345 443\r\n")
			next, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				panic(err)
			}
			newAddr := next.Addr().String()
			newPort := next.Addr().(*net.TCPAddr).Port
			next.Close()
			currentPort.Store(int64(newPort))
			until := time.Now().Add(3 * time.Second)
			for {
				probe, err := net.DialTimeout("tcp", newAddr, 200*time.Millisecond)
				if err == nil {
					probe.Close()
					break
				}
				if time.Now().After(until) {
					panic("port update timeout")
				}
				time.Sleep(50 * time.Millisecond)
			}
			if probe, err := net.DialTimeout("tcp", backend, 200*time.Millisecond); err == nil {
				probe.Close()
				panic("old port still accepting")
			}
			c := tls.Client(existing, &tls.Config{RootCAs: site.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, ServerName: "example.com"})
			if err := c.Handshake(); err != nil {
				panic(err)
			}
			c.Close()
			if os.Getenv("REQUIRE_HEARTBEAT") == "1" && !heartbeat.Load() {
				panic("missing heartbeat")
			}
			fmt.Println("PASS port update with existing connection")
		}
		if err := child.Process.Signal(syscall.SIGTERM); err != nil {
			panic(err)
		}
		fmt.Println("PASS binary HTTP and HTTPS")
	}
	if err := child.Wait(); err != nil {
		panic(err)
	}
	if !traffic.Load() || !online.Load() {
		panic("invalid accounting")
	}
	if rate > 0 && time.Since(start) < 1300*time.Millisecond {
		panic("rate limit inactive")
	}
	fmt.Println("rate Mbps", rate, "elapsed", time.Since(start))
	fmt.Println("PASS PROXY, traffic and device reports")
	fmt.Println("PASS 6 concurrent responses verified, upload bytes per request", len(upload))
}

func verifyBaseline(program, file string, port int, site *httptest.Server, id, pub, body string) {
	old := exec.Command(program, "--config", file)
	old.Stderr = os.Stderr
	old.Stdout = os.Stderr
	if err := old.Start(); err != nil {
		panic(err)
	}
	defer old.Process.Kill()
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	until := time.Now().Add(15 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(until) {
			panic("baseline not listening")
		}
		time.Sleep(100 * time.Millisecond)
	}
	edge, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer edge.Close()
	go func() {
		a, err := edge.Accept()
		if err != nil {
			return
		}
		defer a.Close()
		b, err := net.Dial("tcp", addr)
		if err != nil {
			return
		}
		defer b.Close()
		fmt.Fprint(b, "PROXY TCP4 192.0.2.1 127.0.0.1 12345 443\r\n")
		go func() { io.Copy(b, a); b.(*net.TCPConn).CloseWrite() }()
		io.Copy(a, b)
	}()
	cfg := fmt.Sprintf(`{"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":%d,"id":"%s","encryption":"none","flow":"xtls-rprx-vision"},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"example.com","fingerprint":"chrome","shortId":"abcd","password":"%s"}}}]}`, edge.Addr().(*net.TCPAddr).Port, id, pub)
	client, err := core.StartInstance("json", []byte(cfg))
	if err != nil {
		panic(err)
	}
	defer client.Close()
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: site.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, MinVersion: tls.VersionTLS13}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		dest, err := xnet.ParseDestination("tcp:" + addr)
		if err != nil {
			return nil, err
		}
		return core.Dial(ctx, client, dest)
	}}
	h := http.Client{Transport: tr, Timeout: 12 * time.Second}
	resp, err := h.Get(site.URL)
	if err != nil {
		panic(err)
	}
	data, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(data) != body {
		panic("baseline body")
	}
	if err = old.Process.Signal(syscall.SIGTERM); err != nil {
		panic(err)
	}
	if err = old.Wait(); err != nil {
		panic(err)
	}
	fmt.Println("PASS stable Go baseline HTTPS, reusing unchanged config and port")
}
