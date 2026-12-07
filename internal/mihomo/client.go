// Package mihomo is a small client for the mihomo REST API over a unix socket.
package mihomo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"
)

type Client struct {
	sock string
	http *http.Client
}

func New(sock string) *Client {
	return &Client{sock: sock, http: &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}},
	}}
}

var ErrNotRunning = errors.New("VPN is not running (start it with 'tuncli start')")

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://mihomo"+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		if _, serr := os.Stat(c.sock); serr != nil {
			return ErrNotRunning
		}
		if errors.Is(err, os.ErrPermission) {
			return fmt.Errorf("%w (are you in the group that owns the VPN?)", err)
		}
		return fmt.Errorf("mihomo API: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e struct{ Message string }
		if json.Unmarshal(data, &e) == nil && e.Message != "" {
			return fmt.Errorf("mihomo: %s", e.Message)
		}
		return fmt.Errorf("mihomo: %s %s: %s", method, path, resp.Status)
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Running reports whether mihomo answers on the socket.
func (c *Client) Running(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return c.do(ctx, http.MethodGet, "/version", nil, nil) == nil
}

type Delay struct {
	Time  time.Time `json:"time"`
	Delay int       `json:"delay"`
}

type Proxy struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Now     string   `json:"now"`
	All     []string `json:"all"`
	Alive   bool     `json:"alive"`
	History []Delay  `json:"history"`
}

// LastDelay returns the latest measured delay in ms, 0 if unknown or failed.
func (p Proxy) LastDelay() int {
	if len(p.History) == 0 {
		return 0
	}
	return p.History[len(p.History)-1].Delay
}

type Provider struct {
	Name      string    `json:"name"`
	Proxies   []Proxy   `json:"proxies"`
	UpdatedAt time.Time `json:"updatedAt"`
}

func (c *Client) Proxy(ctx context.Context, name string) (Proxy, error) {
	var p Proxy
	err := c.do(ctx, http.MethodGet, "/proxies/"+url.PathEscape(name), nil, &p)
	return p, err
}

func (c *Client) Provider(ctx context.Context, name string) (Provider, error) {
	var p Provider
	err := c.do(ctx, http.MethodGet, "/providers/proxies/"+url.PathEscape(name), nil, &p)
	return p, err
}

func (c *Client) UpdateProvider(ctx context.Context, name string) error {
	return c.do(ctx, http.MethodPut, "/providers/proxies/"+url.PathEscape(name), nil, nil)
}

func (c *Client) Select(ctx context.Context, group, name string) error {
	return c.do(ctx, http.MethodPut, "/proxies/"+url.PathEscape(group), map[string]string{"name": name}, nil)
}

func (c *Client) CloseConnections(ctx context.Context) error {
	return c.do(ctx, http.MethodDelete, "/connections", nil, nil)
}

// GroupDelay tests every member of a group and returns name -> delay in ms.
func (c *Client) GroupDelay(ctx context.Context, group, testURL string, timeout time.Duration) (map[string]int, error) {
	q := url.Values{"url": {testURL}, "timeout": {fmt.Sprint(timeout.Milliseconds())}}
	out := map[string]int{}
	err := c.do(ctx, http.MethodGet, "/group/"+url.PathEscape(group)+"/delay?"+q.Encode(), nil, &out)
	return out, err
}

// ApplyConfig hot-reloads mihomo with a full config.
func (c *Client) ApplyConfig(ctx context.Context, payload []byte) error {
	return c.do(ctx, http.MethodPut, "/configs?force=true", map[string]string{"payload": string(payload)}, nil)
}
