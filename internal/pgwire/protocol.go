package pgwire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// PostgreSQL v3 protocol constants.
const (
	ProtocolV3    uint32 = 196608   // 3.0 (3 << 16)
	SSLRequest    uint32 = 80877103 // 1234.5679
	GSSENCRequest uint32 = 80877104 // 1234.5680
	CancelRequest uint32 = 80877102 // 1234.5678

	MaxMessageSize = 64 * 1024 * 1024 // 64 MiB defensive limit
)

// Frontend message type bytes.
const (
	MsgQuery        byte = 'Q'
	MsgParse        byte = 'P'
	MsgBind         byte = 'B'
	MsgDescribe     byte = 'D'
	MsgExecute      byte = 'E'
	MsgSync         byte = 'S'
	MsgFlush        byte = 'H'
	MsgClose        byte = 'C'
	MsgTerminate    byte = 'X'
	MsgPassword     byte = 'p'
	MsgCopyData     byte = 'd'
	MsgCopyDone     byte = 'c'
	MsgCopyFail     byte = 'f'
	MsgFunctionCall byte = 'F'
)

// Backend message type bytes.
const (
	BackendAuth              byte = 'R'
	BackendKeyData           byte = 'K'
	BackendParameterStatus   byte = 'S'
	BackendReadyForQuery     byte = 'Z'
	BackendRowDescription    byte = 'T'
	BackendDataRow           byte = 'D'
	BackendCommandComplete   byte = 'C'
	BackendErrorResponse     byte = 'E'
	BackendNoticeResponse    byte = 'N'
	BackendParseComplete     byte = '1'
	BackendBindComplete      byte = '2'
	BackendCloseComplete     byte = '3'
	BackendNoData            byte = 'n'
	BackendEmptyQuery        byte = 'I'
	BackendPortalSuspended   byte = 's'
	BackendParameterDesc     byte = 't'
	BackendCopyInResponse    byte = 'G'
	BackendCopyOutResponse   byte = 'H'
	BackendCopyBothResponse  byte = 'W'
	BackendNotification      byte = 'A'
)

// StartupPacket represents an initial untyped startup/control packet from a PG client.
type StartupPacket struct {
	Code   uint32
	Raw    []byte
	Params map[string]string
}

// Message represents a typed PostgreSQL v3 wire message (type byte + 4-byte length + body).
type Message struct {
	Type byte
	Body []byte
}

// Raw encodes the message back into PostgreSQL wire format.
func (m Message) Raw() []byte {
	out := make([]byte, 1+4+len(m.Body))
	out[0] = m.Type
	binary.BigEndian.PutUint32(out[1:5], uint32(4+len(m.Body)))
	copy(out[5:], m.Body)
	return out
}

// ReadStartupPacket reads an initial length-prefixed PostgreSQL startup or control packet.
func ReadStartupPacket(r io.Reader) (*StartupPacket, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(lenBuf[:])
	if length < 8 || length > MaxMessageSize {
		return nil, fmt.Errorf("invalid startup packet length: %d", length)
	}
	raw := make([]byte, length)
	copy(raw[:4], lenBuf[:])
	if _, err := io.ReadFull(r, raw[4:]); err != nil {
		return nil, err
	}
	code := binary.BigEndian.Uint32(raw[4:8])
	pkt := &StartupPacket{
		Code:   code,
		Raw:    raw,
		Params: make(map[string]string),
	}
	if code == ProtocolV3 && len(raw) > 8 {
		rest := raw[8:]
		for len(rest) > 0 {
			if rest[0] == 0 {
				break
			}
			kEnd := bytes.IndexByte(rest, 0)
			if kEnd < 0 {
				break
			}
			key := string(rest[:kEnd])
			rest = rest[kEnd+1:]
			vEnd := bytes.IndexByte(rest, 0)
			if vEnd < 0 {
				break
			}
			val := string(rest[:vEnd])
			rest = rest[vEnd+1:]
			pkt.Params[key] = val
		}
	}
	return pkt, nil
}

// ReadMessage reads a single typed PostgreSQL v3 message.
func ReadMessage(r io.Reader) (Message, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Message{}, err
	}
	length := binary.BigEndian.Uint32(hdr[1:5])
	if length < 4 || length > MaxMessageSize {
		return Message{}, fmt.Errorf("invalid wire message length %d for type %q", length, hdr[0])
	}
	bodyLen := length - 4
	body := make([]byte, bodyLen)
	if bodyLen > 0 {
		if _, err := io.ReadFull(r, body); err != nil {
			return Message{}, err
		}
	}
	return Message{Type: hdr[0], Body: body}, nil
}

// WriteMessage writes a single typed PostgreSQL v3 message.
func WriteMessage(w io.Writer, msg Message) error {
	_, err := w.Write(msg.Raw())
	return err
}

// DecodeSimpleQuery extracts the SQL string from a 'Q' message body.
func DecodeSimpleQuery(body []byte) string {
	return string(bytes.TrimRight(body, "\x00"))
}

// ParseMsg holds decoded fields from an Extended Query 'P' (Parse) message.
type ParseMsg struct {
	Statement string
	Query     string
	ParamOIDs []uint32
}

// DecodeParse decodes a 'P' (Parse) message body.
func DecodeParse(body []byte) (ParseMsg, error) {
	idx1 := bytes.IndexByte(body, 0)
	if idx1 < 0 {
		return ParseMsg{}, errors.New("malformed Parse: missing statement terminator")
	}
	stmt := string(body[:idx1])
	rest := body[idx1+1:]
	idx2 := bytes.IndexByte(rest, 0)
	if idx2 < 0 {
		return ParseMsg{}, errors.New("malformed Parse: missing query terminator")
	}
	query := string(rest[:idx2])
	rest = rest[idx2+1:]

	var oids []uint32
	if len(rest) >= 2 {
		count := int(binary.BigEndian.Uint16(rest[:2]))
		rest = rest[2:]
		if count > 0 && len(rest) >= count*4 {
			oids = make([]uint32, count)
			for i := 0; i < count; i++ {
				oids[i] = binary.BigEndian.Uint32(rest[i*4 : (i+1)*4])
			}
		}
	}
	return ParseMsg{Statement: stmt, Query: query, ParamOIDs: oids}, nil
}

// BindMsg holds decoded fields from an Extended Query 'B' (Bind) message.
type BindMsg struct {
	Portal    string
	Statement string
	Params    []string // printable summary of bound parameters for N+1 diversity tracking
}

// DecodeBind decodes a 'B' (Bind) message body.
func DecodeBind(body []byte) (BindMsg, error) {
	idx1 := bytes.IndexByte(body, 0)
	if idx1 < 0 {
		return BindMsg{}, errors.New("malformed Bind: missing portal terminator")
	}
	portal := string(body[:idx1])
	rest := body[idx1+1:]
	idx2 := bytes.IndexByte(rest, 0)
	if idx2 < 0 {
		return BindMsg{}, errors.New("malformed Bind: missing statement terminator")
	}
	stmt := string(rest[:idx2])
	rest = rest[idx2+1:]

	// Parameter format codes
	if len(rest) < 2 {
		return BindMsg{Portal: portal, Statement: stmt}, nil
	}
	fmtCount := int(binary.BigEndian.Uint16(rest[:2]))
	rest = rest[2:]
	if len(rest) < fmtCount*2 {
		return BindMsg{Portal: portal, Statement: stmt}, nil
	}
	fmtCodes := make([]uint16, fmtCount)
	for i := 0; i < fmtCount; i++ {
		fmtCodes[i] = binary.BigEndian.Uint16(rest[i*2 : (i+1)*2])
	}
	rest = rest[fmtCount*2:]

	// Parameter values
	if len(rest) < 2 {
		return BindMsg{Portal: portal, Statement: stmt}, nil
	}
	valCount := int(binary.BigEndian.Uint16(rest[:2]))
	rest = rest[2:]
	params := make([]string, 0, valCount)
	for i := 0; i < valCount; i++ {
		if len(rest) < 4 {
			break
		}
		vLen := int32(binary.BigEndian.Uint32(rest[:4]))
		rest = rest[4:]
		if vLen < 0 {
			params = append(params, "NULL")
			continue
		}
		if int(vLen) > len(rest) {
			break
		}
		rawVal := rest[:vLen]
		rest = rest[vLen:]

		isBinary := false
		if fmtCount == 1 && fmtCodes[0] == 1 {
			isBinary = true
		} else if i < fmtCount && fmtCodes[i] == 1 {
			isBinary = true
		}

		if isBinary {
			if len(rawVal) == 4 {
				params = append(params, fmt.Sprintf("%d", int32(binary.BigEndian.Uint32(rawVal))))
			} else if len(rawVal) == 8 {
				params = append(params, fmt.Sprintf("%d", int64(binary.BigEndian.Uint64(rawVal))))
			} else if len(rawVal) <= 16 {
				params = append(params, fmt.Sprintf("0x%x", rawVal))
			} else {
				params = append(params, fmt.Sprintf("0x%x...", rawVal[:8]))
			}
		} else {
			s := string(rawVal)
			if len(s) > 48 {
				s = s[:48] + "..."
			}
			params = append(params, s)
		}
	}
	return BindMsg{Portal: portal, Statement: stmt, Params: params}, nil
}

// ExecuteMsg holds decoded fields from an 'E' (Execute) message.
type ExecuteMsg struct {
	Portal  string
	MaxRows uint32
}

// DecodeExecute decodes an 'E' (Execute) message body.
func DecodeExecute(body []byte) (ExecuteMsg, error) {
	idx := bytes.IndexByte(body, 0)
	if idx < 0 {
		return ExecuteMsg{}, errors.New("malformed Execute: missing portal terminator")
	}
	portal := string(body[:idx])
	var maxRows uint32
	if len(body) >= idx+5 {
		maxRows = binary.BigEndian.Uint32(body[idx+1 : idx+5])
	}
	return ExecuteMsg{Portal: portal, MaxRows: maxRows}, nil
}

// CloseMsg holds decoded fields from a 'C' (Close) message.
type CloseMsg struct {
	Target byte // 'S' prepared statement, 'P' portal
	Name   string
}

// DecodeClose decodes a 'C' (Close) message body.
func DecodeClose(body []byte) (CloseMsg, error) {
	if len(body) < 2 {
		return CloseMsg{}, errors.New("malformed Close message")
	}
	target := body[0]
	name := string(bytes.TrimRight(body[1:], "\x00"))
	return CloseMsg{Target: target, Name: name}, nil
}

// BuildErrorResponse constructs a native PostgreSQL v3 ErrorResponse ('E') message.
func BuildErrorResponse(sqlstate, message, detail, hint string) Message {
	var buf bytes.Buffer
	writeField := func(code byte, val string) {
		if val == "" {
			return
		}
		buf.WriteByte(code)
		buf.WriteString(val)
		buf.WriteByte(0)
	}
	writeField('S', "ERROR")
	writeField('V', "ERROR")
	if sqlstate == "" {
		sqlstate = "42501"
	}
	writeField('C', sqlstate)
	writeField('M', message)
	writeField('D', detail)
	writeField('H', hint)
	buf.WriteByte(0) // terminator
	return Message{Type: BackendErrorResponse, Body: buf.Bytes()}
}

// BuildReadyForQuery constructs a PostgreSQL v3 ReadyForQuery ('Z') message.
func BuildReadyForQuery(txStatus byte) Message {
	if txStatus != 'I' && txStatus != 'T' && txStatus != 'E' {
		txStatus = 'I'
	}
	return Message{Type: BackendReadyForQuery, Body: []byte{txStatus}}
}

// BuildCommandComplete constructs a 'C' (CommandComplete) message.
func BuildCommandComplete(tag string) Message {
	b := make([]byte, len(tag)+1)
	copy(b, tag)
	return Message{Type: BackendCommandComplete, Body: b}
}

// DecodeErrorResponse extracts fields from a backend 'E' message.
func DecodeErrorResponse(body []byte) map[byte]string {
	fields := make(map[byte]string)
	for len(body) > 0 {
		code := body[0]
		if code == 0 {
			break
		}
		body = body[1:]
		idx := bytes.IndexByte(body, 0)
		if idx < 0 {
			break
		}
		fields[code] = string(body[:idx])
		body = body[idx+1:]
	}
	return fields
}

// BuildStartupPacket builds a protocol v3.0 startup packet for client connections.
func BuildStartupPacket(params map[string]string) []byte {
	var payload bytes.Buffer
	var ver [4]byte
	binary.BigEndian.PutUint32(ver[:], ProtocolV3)
	payload.Write(ver[:])
	for k, v := range params {
		payload.WriteString(k)
		payload.WriteByte(0)
		payload.WriteString(v)
		payload.WriteByte(0)
	}
	payload.WriteByte(0)
	out := make([]byte, 4+payload.Len())
	binary.BigEndian.PutUint32(out[:4], uint32(len(out)))
	copy(out[4:], payload.Bytes())
	return out
}

// BuildSSLRequest builds the 8-byte PostgreSQL SSLRequest packet.
func BuildSSLRequest() []byte {
	var b [8]byte
	binary.BigEndian.PutUint32(b[0:4], 8)
	binary.BigEndian.PutUint32(b[4:8], SSLRequest)
	return b[:]
}

// BuildSimpleQuery builds a 'Q' frontend message.
func BuildSimpleQuery(sql string) Message {
	b := make([]byte, len(sql)+1)
	copy(b, sql)
	return Message{Type: MsgQuery, Body: b}
}

// BuildParse builds a 'P' frontend message.
func BuildParse(stmt, query string) Message {
	var buf bytes.Buffer
	buf.WriteString(stmt)
	buf.WriteByte(0)
	buf.WriteString(query)
	buf.WriteByte(0)
	buf.Write([]byte{0, 0}) // 0 param OIDs
	return Message{Type: MsgParse, Body: buf.Bytes()}
}

// BuildBind builds a 'B' frontend message with text parameters.
func BuildBind(portal, stmt string, params ...string) Message {
	var buf bytes.Buffer
	buf.WriteString(portal)
	buf.WriteByte(0)
	buf.WriteString(stmt)
	buf.WriteByte(0)
	buf.Write([]byte{0, 0}) // default text format for all params
	var cnt [2]byte
	binary.BigEndian.PutUint16(cnt[:], uint16(len(params)))
	buf.Write(cnt[:])
	for _, p := range params {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(p)))
		buf.Write(l[:])
		buf.WriteString(p)
	}
	buf.Write([]byte{0, 0}) // default text result formats
	return Message{Type: MsgBind, Body: buf.Bytes()}
}

// BuildExecute builds an 'E' frontend message.
func BuildExecute(portal string, maxRows uint32) Message {
	var buf bytes.Buffer
	buf.WriteString(portal)
	buf.WriteByte(0)
	var r [4]byte
	binary.BigEndian.PutUint32(r[:], maxRows)
	buf.Write(r[:])
	return Message{Type: MsgExecute, Body: buf.Bytes()}
}

// BuildSync builds an 'S' frontend message.
func BuildSync() Message {
	return Message{Type: MsgSync}
}

// BuildTerminate builds an 'X' frontend message.
func BuildTerminate() Message {
	return Message{Type: MsgTerminate}
}
