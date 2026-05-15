package main

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"os"
	"strconv"
)

func buildHeader(teid uint32, payloadLen int) []byte {
	h := make([]byte, 12)
	h[0] = 0x48
	h[1] = 32
	binary.BigEndian.PutUint16(h[2:4], uint16(payloadLen))
	binary.BigEndian.PutUint32(h[4:8], teid)
	h[8] = 0x00
	h[9] = 0x01
	h[10] = 0x00
	h[11] = 0x00
	return h
}

func buildIMSI(imsi string) []byte {
	l := len(imsi)
	ie := make([]byte, 4+l)
	binary.BigEndian.PutUint16(ie[0:2], 1)
	binary.BigEndian.PutUint16(ie[2:4], uint16(l))
	copy(ie[4:], []byte(imsi))
	return ie
}

func buildAPN(apn string) []byte {
	l := len(apn)
	ie := make([]byte, 4+l)
	binary.BigEndian.PutUint16(ie[0:2], 71)
	binary.BigEndian.PutUint16(ie[2:4], uint16(l))
	copy(ie[4:], []byte(apn))
	return ie
}

func buildRAT() []byte {
	ie := make([]byte, 5)
	binary.BigEndian.PutUint16(ie[0:2], 82)
	binary.BigEndian.PutUint16(ie[2:4], 1)
	ie[4] = 6
	return ie
}

func buildServingNetwork() []byte {
	ie := make([]byte, 7)
	binary.BigEndian.PutUint16(ie[0:2], 83)
	binary.BigEndian.PutUint16(ie[2:4], 3)
	ie[4] = 0x00
	ie[5] = 0xF1
	ie[6] = 0x10
	return ie
}

func buildFTEID(teid uint32, ip net.IP) []byte {
	ie := make([]byte, 13)
	binary.BigEndian.PutUint16(ie[0:2], 87)
	binary.BigEndian.PutUint16(ie[2:4], 9)
	ie[4] = 0x85
	binary.BigEndian.PutUint32(ie[5:9], teid)
	copy(ie[9:], ip.To4())
	return ie
}

func buildPDNType() []byte {
	ie := make([]byte, 5)
	binary.BigEndian.PutUint16(ie[0:2], 99)
	binary.BigEndian.PutUint16(ie[2:4], 1)
	ie[4] = 1
	return ie
}

func buildBearerContext() []byte {
	ebi := []byte{0x00, 73, 0x00, 0x01, 0x05}
	qos := []byte{0x00, 80, 0x00, 0x02, 0x09, 0x00}
	payload := append(ebi, qos...)
	ie := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint16(ie[0:2], 93)
	binary.BigEndian.PutUint16(ie[2:4], uint16(len(payload)))
	copy(ie[4:], payload)
	return ie
}

func main() {
	target := "127.0.0.1"
	imsi := "001010000000001"
	teid := rand.Uint32()

	if len(os.Args) >= 2 {
		target = os.Args[1]
	}
	if len(os.Args) >= 3 {
		imsi = os.Args[2]
	}
	if len(os.Args) >= 4 {
		v, err := strconv.ParseUint(os.Args[3], 10, 32)
		if err == nil {
			teid = uint32(v)
		}
	}

	// Detect real outbound IP toward target (no packets sent)
	localIPStr := "127.0.0.1"
	if c, err2 := net.Dial("udp", target+":80"); err2 == nil {
		localIPStr = c.LocalAddr().(*net.UDPAddr).IP.String()
		c.Close()
	}
	localIP := net.ParseIP(localIPStr)

	payload := buildIMSI(imsi)
	payload = append(payload, buildAPN("internet")...)
	payload = append(payload, buildRAT()...)
	payload = append(payload, buildServingNetwork()...)
	payload = append(payload, buildFTEID(teid, localIP)...)
	payload = append(payload, buildPDNType()...)
	payload = append(payload, buildBearerContext()...)

	header := buildHeader(teid, len(payload))
	packet := append(header, payload...)

	addr, err := net.ResolveUDPAddr("udp", target+":2123")
	if err != nil {
		fmt.Fprintf(os.Stderr, "[GTP] Error resolving address: %v\n", err)
		os.Exit(1)
	}

	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[GTP] Error connecting: %v\n", err)
		os.Exit(1)
	}
	defer conn.Close()

	fmt.Printf("[GTP] Sending Create Session Request: IMSI=%s TEID=0x%08X → %s:2123\n", imsi, teid, target)
	conn.Write(packet)
	fmt.Println("[GTP] Done")
}
