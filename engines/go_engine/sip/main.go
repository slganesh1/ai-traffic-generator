package main

import (
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

var (
	localIP   = "127.0.0.1"
	localPort = 0
	target    = "127.0.0.1"
)

// detectLocalIP finds the real outbound IP toward target (no packets sent).
func detectLocalIP(dst string) string {
	conn, err := net.Dial("udp", dst+":80")
	if err != nil {
		return "127.0.0.1"
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).IP.String()
}

func sendSIP(conn net.PacketConn, method, callID string, cseq int) {
	addr, err := net.ResolveUDPAddr("udp", target+":5060")
	if err != nil {
		fmt.Fprintf(os.Stderr, "[SIP] Resolve error: %v\n", err)
		return
	}

	msg := fmt.Sprintf(
		"%s sip:ue@%s SIP/2.0\r\n"+
			"Via: SIP/2.0/UDP %s:%d;branch=z9hG4bK%d\r\n"+
			"From: <sip:ue@%s>;tag=%d\r\n"+
			"To: <sip:ue@%s>\r\n"+
			"Call-ID: %s\r\n"+
			"CSeq: %d %s\r\n"+
			"Contact: <sip:ue@%s:%d>\r\n"+
			"Max-Forwards: 70\r\n"+
			"Content-Length: 0\r\n\r\n",
		method, target,
		localIP, localPort, cseq,
		localIP, cseq,
		target,
		callID,
		cseq, method,
		localIP, localPort,
	)

	conn.WriteTo([]byte(msg), addr)
	fmt.Printf("[SIP] Sent %s\n", method)
}

func sendINVITE(conn net.PacketConn, callID string, cseq int) {
	addr, _ := net.ResolveUDPAddr("udp", target+":5060")

	sdp := fmt.Sprintf(
		"v=0\r\n"+
			"o=- 0 0 IN IP4 %s\r\n"+
			"s=VoLTE Call\r\n"+
			"c=IN IP4 %s\r\n"+
			"t=0 0\r\n"+
			"m=audio 4000 RTP/AVP 0 8\r\n"+
			"a=rtpmap:0 PCMU/8000\r\n"+
			"a=rtpmap:8 PCMA/8000\r\n",
		localIP, localIP,
	)

	msg := fmt.Sprintf(
		"INVITE sip:peer@%s SIP/2.0\r\n"+
			"Via: SIP/2.0/UDP %s:%d;branch=z9hG4bK%d\r\n"+
			"From: <sip:ue@%s>;tag=%d\r\n"+
			"To: <sip:peer@%s>\r\n"+
			"Call-ID: %s\r\n"+
			"CSeq: %d INVITE\r\n"+
			"Contact: <sip:ue@%s:%d>\r\n"+
			"Content-Type: application/sdp\r\n"+
			"Max-Forwards: 70\r\n"+
			"Content-Length: %d\r\n\r\n%s",
		target,
		localIP, localPort, cseq,
		localIP, cseq,
		target,
		callID,
		cseq,
		localIP, localPort,
		len(sdp), sdp,
	)

	conn.WriteTo([]byte(msg), addr)
	fmt.Println("[SIP] Sent INVITE with SDP")
}

func recvResponse(conn net.PacketConn, timeout time.Duration) {
	conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 4096)
	n, addr, err := conn.ReadFrom(buf)
	if err != nil {
		return // timeout or error — silent
	}
	resp := string(buf[:n])
	line := resp
	if idx := strings.Index(resp, "\r\n"); idx >= 0 {
		line = resp[:idx]
	}
	fmt.Printf("[SIP] ← %s  %s\n", addr, line)
}

func main() {
	steps := "REGISTER,INVITE,ACK"

	if len(os.Args) >= 2 {
		target = os.Args[1]
	}
	if len(os.Args) >= 3 {
		steps = os.Args[2]
	}
	// 3rd arg: explicit localIP override (passed by runner.py)
	if len(os.Args) >= 4 {
		localIP = os.Args[3]
	} else {
		localIP = detectLocalIP(target)
	}

	// Bind to 0.0.0.0:0 — OS assigns a free port on the real interface
	conn, err := net.ListenPacket("udp", "0.0.0.0:0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "[SIP] Failed to bind: %v\n", err)
		os.Exit(1)
	}
	defer conn.Close()

	// Read back the OS-assigned port
	localPort = conn.LocalAddr().(*net.UDPAddr).Port

	fmt.Printf("[SIP] UA started on %s:%d (outbound via %s)\n", localIP, localPort, localIP)

	callID := fmt.Sprintf("call-%d@%s", time.Now().UnixNano(), localIP)
	cseq := 1

	for _, step := range strings.Split(steps, ",") {
		step = strings.TrimSpace(strings.ToUpper(step))
		switch step {
		case "REGISTER":
			sendSIP(conn, "REGISTER", callID, cseq)
			cseq++
			recvResponse(conn, 2*time.Second)
		case "INVITE":
			sendINVITE(conn, callID, cseq)
			cseq++
			recvResponse(conn, 2*time.Second)
		case "ACK":
			sendSIP(conn, "ACK", callID, cseq)
			cseq++
			time.Sleep(100 * time.Millisecond)
		case "BYE":
			sendSIP(conn, "BYE", callID, cseq)
			cseq++
			recvResponse(conn, 2*time.Second)
		case "OPTIONS":
			sendSIP(conn, "OPTIONS", callID, cseq)
			cseq++
			recvResponse(conn, 2*time.Second)
		default:
			fmt.Printf("[SIP] Unknown step: %s\n", step)
		}
	}

	fmt.Println("[SIP] Flow complete")
}
