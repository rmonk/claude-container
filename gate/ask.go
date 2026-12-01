// Ask mode: the egress proxy holds requests to hosts its policy doesn't cover and asks,
// through the gate, in the browser. The proxy listens on a UNIX socket that only it and
// the gate mount (never the claude container, so Claude can't answer for itself). It
// sends newline-delimited JSON `state` messages (on connect and after every change) and
// takes `decide` and `forget` commands. The gate keeps one connection open, passes the
// state to signed-in browsers as Server-Sent Events (/auth/ask/events), and forwards
// their answers. pages/ask.js shows the popup in the terminal page.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"regexp"
	"sync"
	"time"
)

const maxAskState = 4 << 20 // bytes in one state message

var (
	errAskUnavailable = errors.New("the egress proxy isn't reachable for questions")
	askHost           = regexp.MustCompile(`^[a-z0-9_.:\[\]-]{1,253}$`)
)

// asker keeps a connection to the proxy's ask socket and the latest state it sent.
type asker struct {
	path string

	mu    sync.Mutex
	conn  net.Conn
	state json.RawMessage // nil while disconnected
	subs  map[chan struct{}]struct{}
}

func newAsker(path string) *asker {
	a := &asker{path: path, subs: map[chan struct{}]struct{}{}}
	if path != "" {
		go a.run()
	}
	return a
}

// run connects, reads state messages and reconnects (with backoff) when the proxy goes away.
func (a *asker) run() {
	backoff, logged := time.Second, false
	for {
		conn, err := net.Dial("unix", a.path)
		if err != nil {
			if !logged {
				log.Printf("gate: ask mode: can't reach the proxy at %s (retrying quietly): %v", a.path, err)
				logged = true
			}
			time.Sleep(backoff)
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		log.Printf("gate: ask mode: connected to the proxy at %s", a.path)
		backoff, logged = time.Second, false
		a.mu.Lock()
		a.conn = conn
		a.mu.Unlock()
		sc := bufio.NewScanner(conn)
		sc.Buffer(make([]byte, 64<<10), maxAskState)
		for sc.Scan() {
			if !json.Valid(sc.Bytes()) {
				continue
			}
			a.set(json.RawMessage(append([]byte(nil), sc.Bytes()...)))
		}
		log.Printf("gate: ask mode: lost the proxy: %v", sc.Err())
		conn.Close()
		a.mu.Lock()
		a.conn = nil
		a.mu.Unlock()
		a.set(nil)
		time.Sleep(time.Second)
	}
}

func (a *asker) set(state json.RawMessage) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.state = state
	for ch := range a.subs {
		select {
		case ch <- struct{}{}:
		default: // already signalled; it reads the latest state anyway
		}
	}
}

// current is the latest state, or a disabled one while the proxy is unreachable.
func (a *asker) current() json.RawMessage {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state == nil {
		return json.RawMessage(`{"type":"state","enabled":false,"available":false,"pending":[],"decisions":[]}`)
	}
	return a.state
}

func (a *asker) subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	a.mu.Lock()
	a.subs[ch] = struct{}{}
	a.mu.Unlock()
	return ch, func() {
		a.mu.Lock()
		delete(a.subs, ch)
		a.mu.Unlock()
	}
}

func (a *asker) send(cmd any) error {
	b, err := json.Marshal(cmd)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.conn == nil {
		return errAskUnavailable
	}
	a.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := a.conn.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("%w: %v", errAskUnavailable, err)
	}
	return nil
}

// askDecision is a saved answer, for the manage page.
type askDecision struct {
	Host   string   `json:"host"`
	Action string   `json:"action"`
	Until  *float64 `json:"until"`
}

func (d askDecision) UntilTime() time.Time {
	if d.Until == nil {
		return time.Time{}
	}
	return time.Unix(int64(*d.Until), 0)
}

// askSummary is what the manage page shows.
type askSummary struct {
	Enabled   bool          `json:"enabled"`
	Decisions []askDecision `json:"decisions"`
}

// summary is nil while the proxy is unreachable.
func (a *asker) summary() *askSummary {
	a.mu.Lock()
	state := a.state
	a.mu.Unlock()
	if state == nil {
		return nil
	}
	var s askSummary
	if json.Unmarshal(state, &s) != nil {
		return nil
	}
	return &s
}

// serveAskEvents streams the state to a signed-in browser until its session ends: it
// expires, its passkey is removed or other browsers are signed out (the session is also
// checked again before every message).
func (g *gate) serveAskEvents(w http.ResponseWriter, r *http.Request) {
	_, until, ok := g.sessionUntil(r)
	if !ok {
		http.Error(w, "not logged in", http.StatusUnauthorized)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	changed, unsubscribe := g.ask.subscribe()
	defer unsubscribe()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	go g.cancelWhenRevoked(ctx, cancel, r)
	expired := time.NewTimer(time.Until(until))
	defer expired.Stop()
	keepalive := time.NewTicker(25 * time.Second)
	defer keepalive.Stop()
	for send := true; ; send = true {
		if _, _, ok := g.sessionUntil(r); !ok {
			return // the EventSource reconnects, and gets a 401 (ask.js then stops)
		}
		if send {
			fmt.Fprintf(w, "data: %s\n\n", g.ask.current())
		} else {
			fmt.Fprint(w, ": keepalive\n\n")
		}
		flusher.Flush()
		select {
		case <-changed:
		case <-keepalive.C:
			send = false
		case <-expired.C:
			return // the EventSource reconnects, and gets a 401 (ask.js then stops)
		case <-ctx.Done():
			return
		}
	}
}

// serveAskCommand forwards a signed-in browser's answer (decide) or forget to the proxy.
func (g *gate) serveAskCommand(w http.ResponseWriter, r *http.Request) {
	if !g.loggedIn(r) {
		jsonError(w, http.StatusUnauthorized, errors.New("not signed in"))
		return
	}
	var body struct {
		Host   string `json:"host"`
		Action string `json:"action"`
		Scope  string `json:"scope"`
	}
	json.NewDecoder(r.Body).Decode(&body)
	if !askHost.MatchString(body.Host) {
		jsonError(w, http.StatusBadRequest, errors.New("bad host name"))
		return
	}
	cmd := map[string]string{"host": body.Host}
	if r.URL.Path == "/auth/ask/decide" {
		if (body.Action != "allow" && body.Action != "deny") ||
			(body.Scope != "once" && body.Scope != "temporary" && body.Scope != "always") {
			jsonError(w, http.StatusBadRequest, errors.New("action must be allow or deny, scope once, temporary or always"))
			return
		}
		cmd["op"], cmd["action"], cmd["scope"] = "decide", body.Action, body.Scope
	} else {
		cmd["op"] = "forget"
	}
	if err := g.ask.send(cmd); err != nil {
		jsonError(w, http.StatusServiceUnavailable, err)
		return
	}
	writeJSON(w, map[string]string{"next": "/auth/manage"})
}
