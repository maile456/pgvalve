package pgwire

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// MockServer is an in-process PostgreSQL v3 wire-protocol server used by `pgvalve demo`
// and automated TCP integration tests. It speaks authentic Startup, AuthenticationOk,
// Simple Query ('Q'), and Extended Query ('P'/'B'/'D'/'E'/'S') messages.
type MockServer struct {
	ln           net.Listener
	QueryLatency time.Duration

	mu       sync.Mutex
	executed []string
	wg       sync.WaitGroup
}

// StartMockServer starts a mock PostgreSQL v3 server on an ephemeral loopback port.
func StartMockServer(latency time.Duration) (*MockServer, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &MockServer{
		ln:           ln,
		QueryLatency: latency,
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

// Addr returns host:port of the mock Postgres server.
func (s *MockServer) Addr() string {
	return s.ln.Addr().String()
}

// ExecutedQueries returns all SQL strings actually executed by the backend (never blocked ones).
func (s *MockServer) ExecutedQueries() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.executed))
	copy(out, s.executed)
	return out
}

// Close shuts down the listener and waits for active handlers.
func (s *MockServer) Close() error {
	err := s.ln.Close()
	s.wg.Wait()
	return err
}

func (s *MockServer) record(sql string) {
	s.mu.Lock()
	s.executed = append(s.executed, strings.TrimSpace(sql))
	s.mu.Unlock()
}

func (s *MockServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer c.Close()
			s.serveConn(c)
		}(conn)
	}
}

func (s *MockServer) serveConn(conn net.Conn) {
	// Handle SSLRequest / GSSENCRequest / StartupMessage loop
	for {
		pkt, err := ReadStartupPacket(conn)
		if err != nil {
			return
		}
		if pkt.Code == SSLRequest || pkt.Code == GSSENCRequest {
			_, _ = conn.Write([]byte{'N'})
			continue
		}
		if pkt.Code == CancelRequest {
			return
		}
		if pkt.Code != ProtocolV3 {
			return
		}
		break
	}

	// Send AuthenticationOk ('R' with int32 0)
	_ = WriteMessage(conn, Message{Type: BackendAuth, Body: []byte{0, 0, 0, 0}})
	// Send server_version parameter status
	_ = WriteMessage(conn, buildParamStatus("server_version", "16.4 (pgvalve-sim)"))
	_ = WriteMessage(conn, buildParamStatus("client_encoding", "UTF8"))
	// Send BackendKeyData
	_ = WriteMessage(conn, Message{Type: BackendKeyData, Body: []byte{0, 0, 4, 210, 1, 2, 3, 4}})
	// Send ReadyForQuery ('I')
	txStatus := byte('I')
	_ = WriteMessage(conn, BuildReadyForQuery(txStatus))

	prepared := make(map[string]string)
	portals := make(map[string]string)

	for {
		msg, err := ReadMessage(conn)
		if err != nil {
			return
		}
		switch msg.Type {
		case MsgTerminate:
			return
		case MsgQuery:
			sql := DecodeSimpleQuery(msg.Body)
			if s.QueryLatency > 0 {
				time.Sleep(s.QueryLatency)
			}
			s.record(sql)
			txStatus = s.handleSQLResponse(conn, sql, txStatus)
			_ = WriteMessage(conn, BuildReadyForQuery(txStatus))

		case MsgParse:
			p, err := DecodeParse(msg.Body)
			if err != nil {
				_ = WriteMessage(conn, BuildErrorResponse("08P01", err.Error(), "", ""))
				continue
			}
			prepared[p.Statement] = p.Query
			_ = WriteMessage(conn, Message{Type: BackendParseComplete})

		case MsgBind:
			b, err := DecodeBind(msg.Body)
			if err != nil {
				_ = WriteMessage(conn, BuildErrorResponse("08P01", err.Error(), "", ""))
				continue
			}
			portals[b.Portal] = prepared[b.Statement]
			_ = WriteMessage(conn, Message{Type: BackendBindComplete})

		case MsgDescribe:
			_ = WriteMessage(conn, Message{Type: BackendNoData})

		case MsgExecute:
			e, err := DecodeExecute(msg.Body)
			if err != nil {
				_ = WriteMessage(conn, BuildErrorResponse("08P01", err.Error(), "", ""))
				continue
			}
			if s.QueryLatency > 0 {
				time.Sleep(s.QueryLatency)
			}
			sql := portals[e.Portal]
			s.record(sql)
			txStatus = s.handleSQLResponse(conn, sql, txStatus)

		case MsgClose:
			c, err := DecodeClose(msg.Body)
			if err == nil {
				if c.Target == 'S' {
					delete(prepared, c.Name)
				} else if c.Target == 'P' {
					delete(portals, c.Name)
				}
			}
			_ = WriteMessage(conn, Message{Type: BackendCloseComplete})

		case MsgSync:
			_ = WriteMessage(conn, BuildReadyForQuery(txStatus))

		case MsgFlush:
			// nothing buffered
		}
	}
}

func (s *MockServer) handleSQLResponse(conn net.Conn, sql string, txStatus byte) byte {
	upper := strings.ToUpper(strings.TrimSpace(sql))
	switch {
	case strings.HasPrefix(upper, "BEGIN") || strings.HasPrefix(upper, "START TRANSACTION"):
		_ = WriteMessage(conn, BuildCommandComplete("BEGIN"))
		return 'T'
	case strings.HasPrefix(upper, "COMMIT") || strings.HasPrefix(upper, "END"):
		_ = WriteMessage(conn, BuildCommandComplete("COMMIT"))
		return 'I'
	case strings.HasPrefix(upper, "ROLLBACK"):
		_ = WriteMessage(conn, BuildCommandComplete("ROLLBACK"))
		return 'I'
	case strings.HasPrefix(upper, "SET "):
		_ = WriteMessage(conn, BuildCommandComplete("SET"))
		return txStatus
	case strings.HasPrefix(upper, "SELECT"):
		// Send 1 column + 1 synthetic data row
		_ = WriteMessage(conn, buildSingleColRowDesc("result"))
		_ = WriteMessage(conn, buildSingleColDataRow("ok"))
		_ = WriteMessage(conn, BuildCommandComplete("SELECT 1"))
		return txStatus
	case strings.HasPrefix(upper, "INSERT"):
		_ = WriteMessage(conn, BuildCommandComplete("INSERT 0 1"))
		return txStatus
	case strings.HasPrefix(upper, "UPDATE"):
		_ = WriteMessage(conn, BuildCommandComplete("UPDATE 1"))
		return txStatus
	case strings.HasPrefix(upper, "DELETE"):
		_ = WriteMessage(conn, BuildCommandComplete("DELETE 1"))
		return txStatus
	case strings.HasPrefix(upper, "CREATE"):
		_ = WriteMessage(conn, BuildCommandComplete("CREATE"))
		return txStatus
	case strings.HasPrefix(upper, "ALTER"):
		_ = WriteMessage(conn, BuildCommandComplete("ALTER TABLE"))
		return txStatus
	case strings.HasPrefix(upper, "DROP"):
		_ = WriteMessage(conn, BuildCommandComplete("DROP"))
		return txStatus
	default:
		_ = WriteMessage(conn, BuildCommandComplete("OK"))
		return txStatus
	}
}

func buildParamStatus(k, v string) Message {
	b := make([]byte, 0, len(k)+len(v)+2)
	b = append(b, k...)
	b = append(b, 0)
	b = append(b, v...)
	b = append(b, 0)
	return Message{Type: BackendParameterStatus, Body: b}
}

func buildSingleColRowDesc(name string) Message {
	b := make([]byte, 0, 2+len(name)+1+18)
	b = append(b, 0, 1) // 1 column
	b = append(b, name...)
	b = append(b, 0)
	b = append(b, make([]byte, 18)...)
	return Message{Type: BackendRowDescription, Body: b}
}

func buildSingleColDataRow(val string) Message {
	b := make([]byte, 2+4+len(val))
	binary.BigEndian.PutUint16(b[0:2], 1)
	binary.BigEndian.PutUint32(b[2:6], uint32(len(val)))
	copy(b[6:], val)
	return Message{Type: BackendDataRow, Body: b}
}

// SimpleClient is a minimal authentic PostgreSQL v3 wire-protocol TCP client
// used by `pgvalve demo` and automated integration tests.
type SimpleClient struct {
	conn     net.Conn
	TxStatus byte
}

// DialClient connects to a PostgreSQL v3 server or proxy and completes startup handshake.
func DialClient(addr, user, database, appName string) (*SimpleClient, error) {
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	// First probe SSLRequest (just like psql / pgx / psycopg)
	if _, err := conn.Write(BuildSSLRequest()); err != nil {
		conn.Close()
		return nil, err
	}
	var sslResp [1]byte
	if _, err := io.ReadFull(conn, sslResp[:]); err != nil {
		conn.Close()
		return nil, err
	}
	if sslResp[0] != 'N' {
		conn.Close()
		return nil, fmt.Errorf("unexpected SSL response byte: %q", sslResp[0])
	}

	params := map[string]string{
		"user":             user,
		"database":         database,
		"application_name": appName,
	}
	if _, err := conn.Write(BuildStartupPacket(params)); err != nil {
		conn.Close()
		return nil, err
	}

	c := &SimpleClient{conn: conn, TxStatus: 'I'}
	for {
		msg, err := ReadMessage(conn)
		if err != nil {
			conn.Close()
			return nil, err
		}
		if msg.Type == BackendErrorResponse {
			conn.Close()
			fields := DecodeErrorResponse(msg.Body)
			return nil, fmt.Errorf("startup error (%s): %s", fields['C'], fields['M'])
		}
		if msg.Type == BackendReadyForQuery {
			if len(msg.Body) > 0 {
				c.TxStatus = msg.Body[0]
			}
			return c, nil
		}
	}
}

// QueryResult captures the wire response of a Simple or Extended query.
type QueryResult struct {
	CommandTag string
	RowCount   int
	Error      map[byte]string
	TxStatus   byte
}

// SimpleQuery executes a Simple Query ('Q') and reads until ReadyForQuery.
func (c *SimpleClient) SimpleQuery(sql string) (*QueryResult, error) {
	if err := WriteMessage(c.conn, BuildSimpleQuery(sql)); err != nil {
		return nil, err
	}
	return c.readUntilReady()
}

// ExtendedQuery sends pipelined Parse + Bind + Execute + Sync and reads until ReadyForQuery.
func (c *SimpleClient) ExtendedQuery(stmt, sql string, params ...string) (*QueryResult, error) {
	var batch []byte
	batch = append(batch, BuildParse(stmt, sql).Raw()...)
	batch = append(batch, BuildBind("", stmt, params...).Raw()...)
	batch = append(batch, BuildExecute("", 0).Raw()...)
	batch = append(batch, BuildSync().Raw()...)
	if _, err := c.conn.Write(batch); err != nil {
		return nil, err
	}
	return c.readUntilReady()
}

// ExecutePrepared runs Bind + Execute + Sync against an already-prepared statement.
func (c *SimpleClient) ExecutePrepared(stmt string, params ...string) (*QueryResult, error) {
	var batch []byte
	batch = append(batch, BuildBind("", stmt, params...).Raw()...)
	batch = append(batch, BuildExecute("", 0).Raw()...)
	batch = append(batch, BuildSync().Raw()...)
	if _, err := c.conn.Write(batch); err != nil {
		return nil, err
	}
	return c.readUntilReady()
}

func (c *SimpleClient) readUntilReady() (*QueryResult, error) {
	res := &QueryResult{}
	for {
		msg, err := ReadMessage(c.conn)
		if err != nil {
			return nil, err
		}
		switch msg.Type {
		case BackendDataRow:
			res.RowCount++
		case BackendCommandComplete:
			res.CommandTag = strings.TrimRight(string(msg.Body), "\x00")
		case BackendErrorResponse:
			res.Error = DecodeErrorResponse(msg.Body)
		case BackendReadyForQuery:
			if len(msg.Body) > 0 {
				res.TxStatus = msg.Body[0]
				c.TxStatus = msg.Body[0]
			}
			return res, nil
		}
	}
}

// Close terminates the PG connection cleanly.
func (c *SimpleClient) Close() error {
	_ = WriteMessage(c.conn, BuildTerminate())
	return c.conn.Close()
}
