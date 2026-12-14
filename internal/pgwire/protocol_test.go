package pgwire

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestStartupPacketRoundTrip(t *testing.T) {
	raw := BuildStartupPacket(map[string]string{
		"user":             "alice",
		"database":         "app_db",
		"application_name": "prisma",
	})
	pkt, err := ReadStartupPacket(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("ReadStartupPacket failed: %v", err)
	}
	if pkt.Code != ProtocolV3 {
		t.Fatalf("expected protocol %d, got %d", ProtocolV3, pkt.Code)
	}
	if pkt.Params["user"] != "alice" || pkt.Params["database"] != "app_db" || pkt.Params["application_name"] != "prisma" {
		t.Fatalf("unexpected startup params: %+v", pkt.Params)
	}
}

func TestSSLRequestPacket(t *testing.T) {
	pkt, err := ReadStartupPacket(bytes.NewReader(BuildSSLRequest()))
	if err != nil {
		t.Fatalf("ReadStartupPacket SSL failed: %v", err)
	}
	if pkt.Code != SSLRequest {
		t.Fatalf("expected SSLRequest %d, got %d", SSLRequest, pkt.Code)
	}
}

func TestExtendedMessageCodecs(t *testing.T) {
	// Parse
	pmRaw := BuildParse("stmt_1", "SELECT * FROM orders WHERE id = $1").Raw()
	msg, err := ReadMessage(bytes.NewReader(pmRaw))
	if err != nil {
		t.Fatalf("ReadMessage Parse failed: %v", err)
	}
	pm, err := DecodeParse(msg.Body)
	if err != nil {
		t.Fatalf("DecodeParse failed: %v", err)
	}
	if pm.Statement != "stmt_1" || pm.Query != "SELECT * FROM orders WHERE id = $1" {
		t.Fatalf("unexpected Parse: %+v", pm)
	}

	// Bind (text params)
	bmRaw := BuildBind("p1", "stmt_1", "42", "active").Raw()
	msg, err = ReadMessage(bytes.NewReader(bmRaw))
	if err != nil {
		t.Fatalf("ReadMessage Bind failed: %v", err)
	}
	bm, err := DecodeBind(msg.Body)
	if err != nil {
		t.Fatalf("DecodeBind failed: %v", err)
	}
	if bm.Portal != "p1" || bm.Statement != "stmt_1" || len(bm.Params) != 2 || bm.Params[0] != "42" || bm.Params[1] != "active" {
		t.Fatalf("unexpected Bind: %+v", bm)
	}

	// Bind (binary int32 param + NULL param)
	var binBody bytes.Buffer
	binBody.WriteString("p2\x00stmt_1\x00")
	binBody.Write([]byte{0, 1, 0, 1}) // 1 format code = binary (1)
	binBody.Write([]byte{0, 2})       // 2 values
	binBody.Write([]byte{0, 0, 0, 4}) // len 4
	var v4 [4]byte
	binary.BigEndian.PutUint32(v4[:], 999)
	binBody.Write(v4[:])
	binBody.Write([]byte{0xFF, 0xFF, 0xFF, 0xFF}) // -1 = NULL
	binBody.Write([]byte{0, 0})
	bmBin, err := DecodeBind(binBody.Bytes())
	if err != nil {
		t.Fatalf("DecodeBind binary failed: %v", err)
	}
	if len(bmBin.Params) != 2 || bmBin.Params[0] != "999" || bmBin.Params[1] != "NULL" {
		t.Fatalf("unexpected binary Bind params: %+v", bmBin.Params)
	}

	// Execute
	emRaw := BuildExecute("p1", 100).Raw()
	msg, err = ReadMessage(bytes.NewReader(emRaw))
	if err != nil {
		t.Fatalf("ReadMessage Execute failed: %v", err)
	}
	em, err := DecodeExecute(msg.Body)
	if err != nil || em.Portal != "p1" || em.MaxRows != 100 {
		t.Fatalf("unexpected Execute: %+v, err=%v", em, err)
	}
}

func TestErrorResponseAndReadyForQuery(t *testing.T) {
	errMsg := BuildErrorResponse("42501", "blocked by pgvalve", "DELETE without WHERE", "add WHERE")
	decoded := DecodeErrorResponse(errMsg.Body)
	if decoded['S'] != "ERROR" || decoded['C'] != "42501" || decoded['M'] != "blocked by pgvalve" || decoded['H'] != "add WHERE" {
		t.Fatalf("unexpected ErrorResponse fields: %+v", decoded)
	}

	rfq := BuildReadyForQuery('T')
	if rfq.Type != BackendReadyForQuery || len(rfq.Body) != 1 || rfq.Body[0] != 'T' {
		t.Fatalf("unexpected ReadyForQuery: %+v", rfq)
	}
}

func TestOversizedMessageRejected(t *testing.T) {
	var bad [5]byte
	bad[0] = MsgQuery
	binary.BigEndian.PutUint32(bad[1:5], MaxMessageSize+10)
	if _, err := ReadMessage(bytes.NewReader(bad[:])); err == nil {
		t.Fatal("expected oversized message error")
	}
}
