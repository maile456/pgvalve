package proxy

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maile456/pgvalve/internal/nplus1"
	"github.com/maile456/pgvalve/internal/pgwire"
	"github.com/maile456/pgvalve/internal/policy"
	"github.com/maile456/pgvalve/internal/rules"
	"github.com/maile456/pgvalve/internal/sqlparse"
)

// QueryEvent is emitted for every intercepted PostgreSQL query (Simple or Extended).
type QueryEvent struct {
	ID            int64           `json:"id"`
	Timestamp     time.Time       `json:"timestamp"`
	ConnID        int64           `json:"conn_id"`
	User          string          `json:"user,omitempty"`
	Database      string          `json:"database,omitempty"`
	AppName       string          `json:"application_name,omitempty"`
	Protocol      string          `json:"protocol"` // simple | extended
	Command       string          `json:"command"`
	Table         string          `json:"table,omitempty"`
	SQL           string          `json:"sql"`
	Fingerprint   string          `json:"fingerprint"`
	FingerprintID string          `json:"fingerprint_id"`
	Params        []string        `json:"params,omitempty"`
	Action        string          `json:"action"` // allow | warn | block
	DurationMS    float64         `json:"duration_ms"`
	RowsReturned  int             `json:"rows_returned"`
	Findings      []rules.Finding `json:"findings,omitempty"`
}

// Snapshot is a consistent point-in-time view of proxy metrics, events, and alerts.
type Snapshot struct {
	StartedAt     time.Time                 `json:"started_at"`
	Mode          policy.Mode               `json:"mode"`
	ListenAddr    string                    `json:"listen_addr"`
	UpstreamAddr  string                    `json:"upstream_addr"`
	TotalQueries  int64                     `json:"total_queries"`
	BlockedCount  int64                     `json:"blocked_count"`
	WarnedCount   int64                     `json:"warned_count"`
	ActiveConns   int64                     `json:"active_conns"`
	RecentEvents  []QueryEvent              `json:"recent_events"`
	BurstAlerts   []nplus1.BurstAlert       `json:"burst_alerts"`
	TopQueries    []nplus1.FingerprintStats `json:"top_queries"`
}

// Options configures a Proxy instance.
type Options struct {
	ListenAddr         string
	UpstreamAddr       string
	UpstreamSSL        bool // Upgrade proxy->upstream via PG SSLRequest + TLS
	UpstreamSSLNoVerify bool // Allow self-signed certs on upstream when UpstreamSSL=true
	Config             *policy.Config
	MaxRecentEvents    int
	OnEvent            func(QueryEvent) // optional synchronous callback (e.g. CLI logging)
}

// Proxy is a concurrent PostgreSQL v3 wire-protocol intercepting proxy.
type Proxy struct {
	opts      Options
	startedAt time.Time
	ln        net.Listener

	mu       sync.RWMutex
	eval     *rules.Evaluator
	detector *nplus1.Detector
	events   []QueryEvent
	subs     map[chan QueryEvent]struct{}

	nextConnID  atomic.Int64
	nextEventID atomic.Int64
	activeConns atomic.Int64
	totalQ      atomic.Int64
	blockedQ    atomic.Int64
	warnedQ     atomic.Int64

	wg sync.WaitGroup
}

// New creates a new Proxy (call Start to listen).
func New(opts Options) *Proxy {
	if opts.Config == nil {
		opts.Config = policy.DefaultConfig(policy.ModeGuard)
	}
	if opts.MaxRecentEvents <= 0 {
		opts.MaxRecentEvents = 500
	}
	return &Proxy{
		opts:      opts,
		startedAt: time.Now(),
		eval:      rules.NewEvaluator(opts.Config),
		detector:  nplus1.NewDetector(opts.Config),
		subs:      make(map[chan QueryEvent]struct{}),
	}
}

// Start binds the TCP listener and starts accepting PostgreSQL clients.
func (p *Proxy) Start() error {
	ln, err := net.Listen("tcp", p.opts.ListenAddr)
	if err != nil {
		return err
	}
	p.ln = ln
	p.wg.Add(1)
	go p.acceptLoop()
	return nil
}

// Addr returns the bound listen address (useful when ListenAddr is "127.0.0.1:0").
func (p *Proxy) Addr() string {
	if p.ln == nil {
		return p.opts.ListenAddr
	}
	return p.ln.Addr().String()
}

// Close stops accepting new connections and waits for active handlers to finish.
func (p *Proxy) Close() error {
	var err error
	if p.ln != nil {
		err = p.ln.Close()
	}
	p.wg.Wait()
	return err
}

// Mode returns the current policy enforcement mode.
func (p *Proxy) Mode() policy.Mode {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.eval.Config().Mode
}

// SetMode changes the active enforcement mode at runtime (e.g. from the WebUI).
func (p *Proxy) SetMode(m policy.Mode) error {
	if !policy.ValidMode(m) {
		return fmt.Errorf("invalid mode %q", m)
	}
	p.mu.Lock()
	p.eval.SetMode(m)
	p.mu.Unlock()
	return nil
}

// Reset clears recorded events, metrics, and N+1 buckets.
func (p *Proxy) Reset() {
	p.mu.Lock()
	p.events = nil
	p.detector.Reset()
	p.mu.Unlock()
	p.totalQ.Store(0)
	p.blockedQ.Store(0)
	p.warnedQ.Store(0)
}

// Subscribe registers a channel to receive live QueryEvents (used by WebUI SSE).
func (p *Proxy) Subscribe() (<-chan QueryEvent, func()) {
	ch := make(chan QueryEvent, 64)
	p.mu.Lock()
	p.subs[ch] = struct{}{}
	p.mu.Unlock()
	cancel := func() {
		p.mu.Lock()
		if _, ok := p.subs[ch]; ok {
			delete(p.subs, ch)
			close(ch)
		}
		p.mu.Unlock()
	}
	return ch, cancel
}

// Snapshot returns a complete report snapshot of proxy state.
func (p *Proxy) Snapshot() Snapshot {
	p.mu.RLock()
	mode := p.eval.Config().Mode
	evCopy := make([]QueryEvent, len(p.events))
	copy(evCopy, p.events)
	p.mu.RUnlock()

	return Snapshot{
		StartedAt:    p.startedAt,
		Mode:         mode,
		ListenAddr:   p.Addr(),
		UpstreamAddr: p.opts.UpstreamAddr,
		TotalQueries: p.totalQ.Load(),
		BlockedCount: p.blockedQ.Load(),
		WarnedCount:  p.warnedQ.Load(),
		ActiveConns:  p.activeConns.Load(),
		RecentEvents: evCopy,
		BurstAlerts:  p.detector.Alerts(),
		TopQueries:   p.detector.TopFingerprints(25),
	}
}

func (p *Proxy) publish(ev QueryEvent) {
	p.totalQ.Add(1)
	if ev.Action == "block" {
		p.blockedQ.Add(1)
	} else if ev.Action == "warn" {
		p.warnedQ.Add(1)
	}

	p.mu.Lock()
	p.events = append(p.events, ev)
	if len(p.events) > p.opts.MaxRecentEvents {
		p.events = p.events[len(p.events)-p.opts.MaxRecentEvents:]
	}
	for ch := range p.subs {
		select {
		case ch <- ev:
		default:
			// Drop for slow SSE consumer rather than stalling DB traffic
		}
	}
	p.mu.Unlock()

	if p.opts.OnEvent != nil {
		p.opts.OnEvent(ev)
	}
}

func (p *Proxy) acceptLoop() {
	defer p.wg.Done()
	for {
		clientConn, err := p.ln.Accept()
		if err != nil {
			return
		}
		connID := p.nextConnID.Add(1)
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			p.activeConns.Add(1)
			defer p.activeConns.Add(-1)
			p.handleConn(connID, clientConn)
		}()
	}
}

type portalBinding struct {
	stmtName string
	params   []string
}

type pendingExec struct {
	stmt       sqlparse.Statement
	rawSQL     string
	protocol   string
	params     []string
	findings   []rules.Finding
	startedAt  time.Time
	rows       int
}

func (p *Proxy) handleConn(connID int64, clientConn net.Conn) {
	defer clientConn.Close()

	// 1. Complete client startup control loop (SSLRequest / GSSENCRequest / CancelRequest / StartupMessage)
	var startup *pgwire.StartupPacket
	for {
		pkt, err := pgwire.ReadStartupPacket(clientConn)
		if err != nil {
			return
		}
		switch pkt.Code {
		case pgwire.SSLRequest, pgwire.GSSENCRequest:
			// Local proxy speaks plaintext to local clients; upstream TLS is handled separately.
			if _, err := clientConn.Write([]byte{'N'}); err != nil {
				return
			}
			continue
		case pgwire.CancelRequest:
			// Forward query cancellation directly to upstream
			up, err := net.DialTimeout("tcp", p.opts.UpstreamAddr, 5*time.Second)
			if err == nil {
				_, _ = up.Write(pkt.Raw)
				up.Close()
			}
			return
		case pgwire.ProtocolV3:
			startup = pkt
		default:
			_ = pgwire.WriteMessage(clientConn, pgwire.BuildErrorResponse("0A000", fmt.Sprintf("pgvalve: unsupported startup protocol code %d", pkt.Code), "", ""))
			return
		}
		break
	}

	// 2. Dial upstream PostgreSQL server (with optional SSL upgrade for cloud DBs)
	upConn, err := p.dialUpstream()
	if err != nil {
		_ = pgwire.WriteMessage(clientConn, pgwire.BuildErrorResponse("08006", fmt.Sprintf("pgvalve: cannot connect to upstream %s: %v", p.opts.UpstreamAddr, err), "", ""))
		return
	}
	defer upConn.Close()

	// Forward client's StartupMessage verbatim to upstream
	if _, err := upConn.Write(startup.Raw); err != nil {
		return
	}

	sess := &rules.SessionState{
		User:            startup.Params["user"],
		Database:        startup.Params["database"],
		ApplicationName: startup.Params["application_name"],
	}

	// 3. Transparent authentication & startup phase until first ReadyForQuery ('Z')
	txStatus, err := relayAuthPhase(clientConn, upConn)
	if err != nil {
		return
	}
	sess.InTransaction = txStatus == 'T'

	// 4. Main Query Interception Loop (half-duplex per PG wire protocol with pipelined Extended batching)
	prepared := make(map[string]string)
	portals := make(map[string]portalBinding)

	var extBuf []pgwire.Message
	var extPending []*pendingExec
	var extBlockFinding *rules.Finding
	var extBlockSQL string
	var extBlockStmt sqlparse.Statement
	var extBlockParams []string

	resetExt := func() {
		extBuf = extBuf[:0]
		extPending = extPending[:0]
		extBlockFinding = nil
		extBlockSQL = ""
		extBlockStmt = sqlparse.Statement{}
		extBlockParams = nil
	}

	for {
		msg, err := pgwire.ReadMessage(clientConn)
		if err != nil {
			return
		}

		switch msg.Type {
		case pgwire.MsgTerminate:
			_ = pgwire.WriteMessage(upConn, msg)
			return

		case pgwire.MsgQuery:
			// Simple Query ('Q')
			rawSQL := pgwire.DecodeSimpleQuery(msg.Body)
			start := time.Now()

			p.mu.RLock()
			stmts, findings := p.eval.EvaluateSQL(rawSQL, sess)
			slowMS := p.eval.Config().SlowQueryMS
			p.mu.RUnlock()

			primaryStmt := sqlparse.Statement{Raw: strings.TrimSpace(rawSQL)}
			if len(stmts) > 0 {
				primaryStmt = stmts[0]
			}

			if blk, isBlocked := rules.FirstBlocking(findings); isBlocked {
				// Block cleanly at the wire layer without forwarding to upstream!
				errMsg := buildBlockError(*blk)
				if err := pgwire.WriteMessage(clientConn, errMsg); err != nil {
					return
				}
				if err := pgwire.WriteMessage(clientConn, pgwire.BuildReadyForQuery(txStatus)); err != nil {
					return
				}
				dur := time.Since(start)
				p.detector.Record(primaryStmt, nil, dur, true, time.Now())
				p.publish(p.makeEvent(connID, sess, "simple", primaryStmt, rawSQL, nil, "block", dur, 0, findings))
				continue
			}

			// Forward Simple Query to upstream and relay responses until ReadyForQuery ('Z')
			if err := pgwire.WriteMessage(upConn, msg); err != nil {
				return
			}
			rows, newTx, err := relaySimpleResponse(clientConn, upConn)
			if err != nil {
				return
			}
			txStatus = newTx
			sess.InTransaction = txStatus == 'T'
			dur := time.Since(start)

			// Run runtime N+1 / duplicate / slow-query detectors
			findings = p.appendRuntimeFindings(primaryStmt, nil, dur, slowMS, findings)
			action := classifyAction(findings)
			p.publish(p.makeEvent(connID, sess, "simple", primaryStmt, rawSQL, primaryStmt.Literals, action, dur, rows, findings))

		case pgwire.MsgParse:
			extBuf = append(extBuf, msg)
			pm, err := pgwire.DecodeParse(msg.Body)
			if err == nil {
				prepared[pm.Statement] = pm.Query
			}

		case pgwire.MsgBind:
			extBuf = append(extBuf, msg)
			bm, err := pgwire.DecodeBind(msg.Body)
			if err == nil {
				portals[bm.Portal] = portalBinding{stmtName: bm.Statement, params: bm.Params}
			}

		case pgwire.MsgDescribe, pgwire.MsgClose:
			extBuf = append(extBuf, msg)
			if msg.Type == pgwire.MsgClose {
				if cm, err := pgwire.DecodeClose(msg.Body); err == nil {
					if cm.Target == 'S' {
						delete(prepared, cm.Name)
					} else if cm.Target == 'P' {
						delete(portals, cm.Name)
					}
				}
			}

		case pgwire.MsgExecute:
			extBuf = append(extBuf, msg)
			em, err := pgwire.DecodeExecute(msg.Body)
			if err == nil {
				binding := portals[em.Portal]
				rawSQL := prepared[binding.stmtName]
				if rawSQL != "" {
					p.mu.RLock()
					stmts, findings := p.eval.EvaluateSQL(rawSQL, sess)
					p.mu.RUnlock()

					primaryStmt := sqlparse.Statement{Raw: strings.TrimSpace(rawSQL)}
					if len(stmts) > 0 {
						primaryStmt = stmts[0]
					}
					if blk, isBlocked := rules.FirstBlocking(findings); isBlocked && extBlockFinding == nil {
						cp := *blk
						extBlockFinding = &cp
						extBlockSQL = rawSQL
						extBlockStmt = primaryStmt
						extBlockParams = binding.params
					}
					extPending = append(extPending, &pendingExec{
						stmt:      primaryStmt,
						rawSQL:    rawSQL,
						protocol:  "extended",
						params:    binding.params,
						findings:  findings,
						startedAt: time.Now(),
					})
				}
			}

		case pgwire.MsgSync:
			extBuf = append(extBuf, msg)
			if extBlockFinding != nil {
				// Atomic Extended batch block: ZERO bytes of the blocked pipeline touched upstream!
				if err := pgwire.WriteMessage(clientConn, buildBlockError(*extBlockFinding)); err != nil {
					return
				}
				if err := pgwire.WriteMessage(clientConn, pgwire.BuildReadyForQuery(txStatus)); err != nil {
					return
				}
				var blockFindings []rules.Finding
				for _, pe := range extPending {
					blockFindings = append(blockFindings, pe.findings...)
				}
				dur := time.Since(extPending[0].startedAt)
				p.detector.Record(extBlockStmt, extBlockParams, dur, true, time.Now())
				p.publish(p.makeEvent(connID, sess, "extended", extBlockStmt, extBlockSQL, extBlockParams, "block", dur, 0, blockFindings))
				resetExt()
				continue
			}

			// Flush entire allowed Extended Query batch to upstream in one write
			batchStart := time.Now()
			if err := writeBatch(upConn, extBuf); err != nil {
				return
			}
			newTx, execRows, err := relayExtendedResponse(clientConn, upConn, len(extPending))
			if err != nil {
				return
			}
			txStatus = newTx
			sess.InTransaction = txStatus == 'T'
			batchDur := time.Since(batchStart)

			p.mu.RLock()
			slowMS := p.eval.Config().SlowQueryMS
			p.mu.RUnlock()

			perExecDur := batchDur
			if len(extPending) > 1 {
				perExecDur = batchDur / time.Duration(len(extPending))
			}
			for i, pe := range extPending {
				rows := 0
				if i < len(execRows) {
					rows = execRows[i]
				}
				findings := p.appendRuntimeFindings(pe.stmt, pe.params, perExecDur, slowMS, pe.findings)
				action := classifyAction(findings)
				p.publish(p.makeEvent(connID, sess, "extended", pe.stmt, pe.rawSQL, pe.params, action, perExecDur, rows, findings))
			}
			resetExt()

		case pgwire.MsgFlush:
			extBuf = append(extBuf, msg)
			if extBlockFinding == nil {
				if err := writeBatch(upConn, extBuf); err != nil {
					return
				}
				extBuf = extBuf[:0]
			}

		default:
			// COPY / FunctionCall / Password passthrough
			if err := pgwire.WriteMessage(upConn, msg); err != nil {
				return
			}
		}
	}
}

func (p *Proxy) dialUpstream() (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", p.opts.UpstreamAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	if !p.opts.UpstreamSSL {
		return conn, nil
	}
	// Perform PostgreSQL SSLRequest upgrade to upstream
	if _, err := conn.Write(pgwire.BuildSSLRequest()); err != nil {
		conn.Close()
		return nil, err
	}
	var resp [1]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		conn.Close()
		return nil, err
	}
	if resp[0] != 'S' {
		conn.Close()
		return nil, fmt.Errorf("upstream refused SSL upgrade (got %q)", resp[0])
	}
	host, _, _ := net.SplitHostPort(p.opts.UpstreamAddr)
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: p.opts.UpstreamSSLNoVerify,
		MinVersion:         tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		tlsConn.Close()
		return nil, err
	}
	return tlsConn, nil
}

func relayAuthPhase(clientConn, upConn net.Conn) (byte, error) {
	for {
		msg, err := pgwire.ReadMessage(upConn)
		if err != nil {
			return 'I', err
		}
		if err := pgwire.WriteMessage(clientConn, msg); err != nil {
			return 'I', err
		}
		switch msg.Type {
		case pgwire.BackendErrorResponse:
			return 'I', io.EOF
		case pgwire.BackendReadyForQuery:
			tx := byte('I')
			if len(msg.Body) > 0 {
				tx = msg.Body[0]
			}
			return tx, nil
		case pgwire.BackendAuth:
			// Auth types needing client response: Cleartext(3), MD5(5), SASL(10), SASLContinue(11)
			if len(msg.Body) >= 4 {
				authType := uint32(msg.Body[0])<<24 | uint32(msg.Body[1])<<16 | uint32(msg.Body[2])<<8 | uint32(msg.Body[3])
				if authType == 3 || authType == 5 || authType == 10 || authType == 11 {
					cmsg, err := pgwire.ReadMessage(clientConn)
					if err != nil {
						return 'I', err
					}
					if err := pgwire.WriteMessage(upConn, cmsg); err != nil {
						return 'I', err
					}
				}
			}
		}
	}
}

func relaySimpleResponse(clientConn, upConn net.Conn) (int, byte, error) {
	rows := 0
	for {
		msg, err := pgwire.ReadMessage(upConn)
		if err != nil {
			return rows, 'I', err
		}
		if err := pgwire.WriteMessage(clientConn, msg); err != nil {
			return rows, 'I', err
		}
		switch msg.Type {
		case pgwire.BackendDataRow:
			rows++
		case pgwire.BackendCopyInResponse:
			// Relay client COPY stream until CopyDone ('c') or CopyFail ('f')
			for {
				cmsg, err := pgwire.ReadMessage(clientConn)
				if err != nil {
					return rows, 'I', err
				}
				if err := pgwire.WriteMessage(upConn, cmsg); err != nil {
					return rows, 'I', err
				}
				if cmsg.Type == pgwire.MsgCopyDone || cmsg.Type == pgwire.MsgCopyFail {
					break
				}
			}
		case pgwire.BackendReadyForQuery:
			tx := byte('I')
			if len(msg.Body) > 0 {
				tx = msg.Body[0]
			}
			return rows, tx, nil
		}
	}
}

func relayExtendedResponse(clientConn, upConn net.Conn, expectedExecs int) (byte, []int, error) {
	execRows := make([]int, 0, expectedExecs)
	curRows := 0
	for {
		msg, err := pgwire.ReadMessage(upConn)
		if err != nil {
			return 'I', execRows, err
		}
		if err := pgwire.WriteMessage(clientConn, msg); err != nil {
			return 'I', execRows, err
		}
		switch msg.Type {
		case pgwire.BackendDataRow:
			curRows++
		case pgwire.BackendCommandComplete, pgwire.BackendEmptyQuery, pgwire.BackendPortalSuspended:
			execRows = append(execRows, curRows)
			curRows = 0
		case pgwire.BackendReadyForQuery:
			tx := byte('I')
			if len(msg.Body) > 0 {
				tx = msg.Body[0]
			}
			return tx, execRows, nil
		}
	}
}

func writeBatch(w io.Writer, msgs []pgwire.Message) error {
	var raw []byte
	for _, m := range msgs {
		raw = append(raw, m.Raw()...)
	}
	_, err := w.Write(raw)
	return err
}

func buildBlockError(f rules.Finding) pgwire.Message {
	msg := fmt.Sprintf("pgvalve [%s] %s", f.RuleID, f.Message)
	detail := f.Detail
	if f.LockMode != "" {
		detail = fmt.Sprintf("Lock: %s | %s", f.LockMode, detail)
	}
	hint := f.SafeFix
	if hint == "" {
		hint = "Adjust policy in pgvalve.yaml or run in --mode observe"
	}
	return pgwire.BuildErrorResponse(f.SQLState, msg, detail, hint)
}

func (p *Proxy) appendRuntimeFindings(stmt sqlparse.Statement, params []string, dur time.Duration, slowMS int, existing []rules.Finding) []rules.Finding {
	findings := existing
	if rf, _ := p.detector.Record(stmt, params, dur, false, time.Now()); rf != nil {
		findings = append(findings, *rf)
	}
	if slowMS > 0 && dur >= time.Duration(slowMS)*time.Millisecond {
		findings = append(findings, rules.Finding{
			RuleID:     "PV303",
			RuleName:   "slow-query",
			Category:   "runtime",
			Action:     policy.ActionWarn,
			SQLState:   "01000",
			Message:    fmt.Sprintf("Slow query took %.1fms (threshold: %dms)", float64(dur.Microseconds())/1000.0, slowMS),
			Detail:     stmt.Fingerprint,
			SafeFix:    "Inspect with EXPLAIN (ANALYZE, BUFFERS) and check indexes",
			Table:      stmt.TargetTable,
			SQLSnippet: stmt.Fingerprint,
		})
	}
	return findings
}

func classifyAction(findings []rules.Finding) string {
	for _, f := range findings {
		if f.Action == policy.ActionBlock {
			return "block"
		}
	}
	if len(findings) > 0 {
		return "warn"
	}
	return "allow"
}

func (p *Proxy) makeEvent(connID int64, sess *rules.SessionState, proto string, stmt sqlparse.Statement, rawSQL string, params []string, action string, dur time.Duration, rows int, findings []rules.Finding) QueryEvent {
	cleanSQL := strings.TrimSpace(rawSQL)
	if len(cleanSQL) > 512 {
		cleanSQL = cleanSQL[:512] + "..."
	}
	return QueryEvent{
		ID:            p.nextEventID.Add(1),
		Timestamp:     time.Now(),
		ConnID:        connID,
		User:          sess.User,
		Database:      sess.Database,
		AppName:       sess.ApplicationName,
		Protocol:      proto,
		Command:       stmt.Command,
		Table:         stmt.TargetTable,
		SQL:           cleanSQL,
		Fingerprint:   stmt.Fingerprint,
		FingerprintID: stmt.FingerprintID,
		Params:        params,
		Action:        action,
		DurationMS:    float64(dur.Microseconds()) / 1000.0,
		RowsReturned:  rows,
		Findings:      findings,
	}
}
