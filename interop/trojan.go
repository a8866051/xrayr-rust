package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	_ "github.com/XrayR-project/XrayR/cmd/distro/all"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"
)

func must(e error) {
	if e != nil {
		panic(e)
	}
}
func main() {
	const pass = "cd48bc97-4501-41ef-87ef-c58a051ced42"
	l, e := net.Listen("tcp", "127.0.0.1:0")
	must(e)
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	var online, traffic atomic.Bool
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		data := "[]"
		switch r.URL.Path {
		case "/mod_mu/nodes/7/info":
			data = fmt.Sprintf(`{"version":"2023.3","custom_config":{"offset_port_node":"%d","network":"ws","path":"/socket","host":"node.example"}}`, port)
		case "/mod_mu/users":
			data = fmt.Sprintf(`[{"id":7,"uuid":"%s"}]`, pass)
		case "/mod_mu/users/traffic", "/mod_mu/users/aliveip":
			var report struct {
				Data []struct {
					UID  int `json:"user_id"`
					U, D int
					IP   string
				}
			}
			if json.NewDecoder(r.Body).Decode(&report) == nil && len(report.Data) == 1 && report.Data[0].UID == 7 {
				row := report.Data[0]
				if strings.HasSuffix(r.URL.Path, "traffic") {
					if row.U > 0 && row.D > 0 {
						traffic.Store(true)
					}
				} else {
					online.Store(row.IP == "127.0.0.1")
				}
			}
		}
		fmt.Fprintf(w, `{"ret":1,"data":%s}`, data)
	}))
	defer panel.Close()
	cfg := fmt.Sprintf(`Nodes:
  - PanelType: SSpanel
    ApiConfig:
      ApiHost: %s
      ApiKey: mock
      NodeID: 7
      NodeType: Trojan
      DisableCustomConfig: false
      EnableVless: false
      VlessFlow: ""
    ControllerConfig:
      ListenIP: 127.0.0.1
      UpdatePeriodic: 1
      EnableREALITY: false
      EnableProxyProtocol: false
      CertConfig:
        CertMode: none
`, panel.URL)
	if template := os.Getenv("LOCAL_TEMPLATE"); template != "" {
		b, e := os.ReadFile(template)
		must(e)
		cfg = strings.ReplaceAll(string(b), "PANEL_URL", panel.URL)
	}
	dir, e := os.MkdirTemp("", "ws-test")
	must(e)
	defer os.RemoveAll(dir)
	file := dir + "/config.yml"
	must(os.WriteFile(file, []byte(cfg), 0600))
	child := exec.Command(os.Args[1], "--config", file)
	child.Stderr = os.Stderr
	stdout, e := child.StdoutPipe()
	must(e)
	must(child.Start())
	defer child.Process.Kill()
	line, e := bufio.NewReader(stdout).ReadString(10)
	must(e)
	if strings.TrimSpace(line) != fmt.Sprint(port) {
		panic("port mismatch")
	}
	client := func(path, pw string) *core.Instance {
		c, e := core.StartInstance("json", []byte(fmt.Sprintf(`{"outbounds":[{"protocol":"trojan","settings":{"servers":[{"address":"127.0.0.1","port":%d,"password":"%s"}]},"streamSettings":{"network":"ws","wsSettings":{"path":"%s","host":"node.example"}}}]}`, port, pw, path)))
		must(e)
		return c
	}
	body := strings.Repeat("test!", 80000)
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if string(b) != body {
			w.WriteHeader(400)
			return
		}
		io.WriteString(w, body)
	}))
	defer site.Close()
	exchange := func(c *core.Instance) bool {
		tr := site.Client().Transport.(*http.Transport).Clone()
		defer tr.CloseIdleConnections()
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			d, e := xnet.ParseDestination("tcp:" + addr)
			if e != nil {
				return nil, e
			}
			return core.Dial(ctx, c, d)
		}
		h := http.Client{Transport: tr, Timeout: 6 * time.Second}
		resp, e := h.Post(site.URL, "application/octet-stream", strings.NewReader(body))
		if e != nil {
			fmt.Println(e)
			return false
		}
		defer resp.Body.Close()
		b, e := io.ReadAll(resp.Body)
		return e == nil && string(b) == body
	}
	good := client("/socket", pass)
	defer good.Close()
	if !exchange(good) {
		panic("TCP failed")
	}
	fmt.Println("HTTPS upload/download OK")
	u, e := net.ListenPacket("udp", "127.0.0.1:0")
	must(e)
	defer u.Close()
	go func() {
		b := make([]byte, 1024)
		n, a, e := u.ReadFrom(b)
		if e == nil {
			u.WriteTo(b[:n], a)
		}
	}()
	dst, e := xnet.ParseDestination("udp:" + u.LocalAddr().String())
	must(e)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	conn, e := core.Dial(ctx, good, dst)
	must(e)
	defer conn.Close()
	_, e = conn.Write([]byte("datagram"))
	must(e)
	buf := make([]byte, 64)
	n, e := conn.Read(buf)
	must(e)
	if string(buf[:n]) != "datagram" {
		panic("UDP mismatch")
	}
	fmt.Println("UDP OK")
	for _, pair := range [][2]string{{"/socket", "invalid"}, {"/wrong", pass}} {
		c := client(pair[0], pair[1])
		if exchange(c) {
			panic("accepted invalid request")
		}
		c.Close()
	}
	for i := 0; i < 40 && (!online.Load() || !traffic.Load()); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if !online.Load() || !traffic.Load() {
		panic("missing reports")
	}
	fmt.Println("Trojan WS authentication, path and reports OK")
}
