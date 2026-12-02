package discovery

import (
	"context"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	mdnsMulticastIPv4 = "224.0.0.251:5353"
	serviceNameFQDN   = "_lanroom._tcp.local."
	hostNameFQDN      = "lanroom.local."
)

// HubBeacon describes a LanRoom Hub discovered via mDNS on the local network.
type HubBeacon struct {
	Scheme   string   `json:"scheme"`
	ServerID string   `json:"server_id"`
	Host     string   `json:"host"`
	IPs      []string `json:"ips"`
	HTTPPort int      `json:"http_port"`
}

// MDNSResponder answers multicast DNS queries for _lanroom._tcp.local. and lanroom.local.
type MDNSResponder struct {
	beacon HubBeacon
	conns  []*net.UDPConn
	mu     sync.Mutex
	closed bool
}

// StartMDNSResponder starts listening on physical LAN interfaces for mDNS queries and announces the Hub.
func StartMDNSResponder(beacon HubBeacon, lanIPs []net.IP) (*MDNSResponder, error) {
	addr, err := net.ResolveUDPAddr("udp4", mdnsMulticastIPv4)
	if err != nil {
		return nil, err
	}

	r := &MDNSResponder{beacon: beacon}
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagMulticast == 0 {
			continue
		}
		if IsVirtualInterface(iface.Name) {
			continue
		}
		conn, err := net.ListenMulticastUDP("udp4", &iface, addr)
		if err != nil {
			continue
		}
		_ = conn.SetReadBuffer(65536)
		r.conns = append(r.conns, conn)
		go r.serveConn(conn, addr, lanIPs)
	}

	if len(r.conns) == 0 {
		return nil, fmt.Errorf("no multicast-capable LAN interface available for mDNS")
	}

	r.announce(addr, lanIPs)
	return r, nil
}

func (r *MDNSResponder) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.closed = true
	for _, c := range r.conns {
		_ = c.Close()
	}
}

func (r *MDNSResponder) serveConn(conn *net.UDPConn, mcastAddr *net.UDPAddr, lanIPs []net.IP) {
	buf := make([]byte, 4096)
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			r.mu.Lock()
			closed := r.closed
			r.mu.Unlock()
			if closed {
				return
			}
			continue
		}
		var msg dnsmessage.Message
		if err := msg.Unpack(buf[:n]); err != nil || msg.Header.Response {
			continue
		}
		matched := false
		for _, q := range msg.Questions {
			qName := strings.ToLower(q.Name.String())
			if qName == serviceNameFQDN || qName == hostNameFQDN || strings.HasSuffix(qName, "._lanroom._tcp.local.") {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		respBytes, err := r.buildResponse(lanIPs)
		if err != nil {
			continue
		}
		_, _ = conn.WriteToUDP(respBytes, mcastAddr)
		if src != nil {
			_, _ = conn.WriteToUDP(respBytes, src)
		}
	}
}

func (r *MDNSResponder) announce(mcastAddr *net.UDPAddr, lanIPs []net.IP) {
	respBytes, err := r.buildResponse(lanIPs)
	if err != nil {
		return
	}
	for _, c := range r.conns {
		if _, err := c.WriteToUDP(respBytes, mcastAddr); err != nil {
			log.Printf("[mdns] initial announce warning: %v", err)
		}
	}
}

func (r *MDNSResponder) buildResponse(lanIPs []net.IP) ([]byte, error) {
	svcName, _ := dnsmessage.NewName(serviceNameFQDN)
	instName, _ := dnsmessage.NewName(fmt.Sprintf("hub-%s.%s", shortID(r.beacon.ServerID), serviceNameFQDN))
	hostName, _ := dnsmessage.NewName(hostNameFQDN)

	txts := []string{
		"server_id=" + r.beacon.ServerID,
		"scheme=" + r.beacon.Scheme,
		fmt.Sprintf("http_port=%d", r.beacon.HTTPPort),
	}

	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			Response:      true,
			Authoritative: true,
		},
		Answers: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{Name: svcName, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET, TTL: 120},
				Body:   &dnsmessage.PTRResource{PTR: instName},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: instName, Type: dnsmessage.TypeSRV, Class: dnsmessage.ClassINET, TTL: 120},
				Body:   &dnsmessage.SRVResource{Priority: 0, Weight: 0, Port: uint16(r.beacon.HTTPPort), Target: hostName},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: instName, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 120},
				Body:   &dnsmessage.TXTResource{TXT: txts},
			},
		},
	}

	for _, ip := range lanIPs {
		ip4 := ip.To4()
		if ip4 == nil {
			continue
		}
		var a [4]byte
		copy(a[:], ip4)
		msg.Answers = append(msg.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: hostName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 120},
			Body:   &dnsmessage.AResource{A: a},
		})
	}
	return msg.Pack()
}

// DiscoverHubs sends an mDNS PTR query for _lanroom._tcp.local. and collects HubBeacons until ctx/timeout expires.
func DiscoverHubs(ctx context.Context, timeout time.Duration) ([]HubBeacon, error) {
	mcastAddr, err := net.ResolveUDPAddr("udp4", mdnsMulticastIPv4)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	svcName, _ := dnsmessage.NewName(serviceNameFQDN)
	q := dnsmessage.Message{
		Questions: []dnsmessage.Question{
			{Name: svcName, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET},
		},
	}
	pkt, err := q.Pack()
	if err != nil {
		return nil, err
	}
	_, _ = conn.WriteToUDP(pkt, mcastAddr)

	deadline := time.Now().Add(timeout)
	_ = conn.SetReadDeadline(deadline)

	byServer := make(map[string]*HubBeacon)
	buf := make([]byte, 4096)

	for {
		select {
		case <-ctx.Done():
			return mapValues(byServer), nil
		default:
		}
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		var msg dnsmessage.Message
		if err := msg.Unpack(buf[:n]); err != nil || !msg.Header.Response {
			continue
		}
		b := parseBeaconFromDNS(&msg, src)
		if b != nil && b.ServerID != "" {
			byServer[b.ServerID] = b
		}
	}
	return mapValues(byServer), nil
}

func parseBeaconFromDNS(msg *dnsmessage.Message, src *net.UDPAddr) *HubBeacon {
	b := &HubBeacon{Scheme: "http", Host: "lanroom.local"}
	all := append([]dnsmessage.Resource{}, msg.Answers...)
	all = append(all, msg.Additionals...)

	for _, res := range all {
		switch body := res.Body.(type) {
		case *dnsmessage.TXTResource:
			for _, kv := range body.TXT {
				k, v, ok := strings.Cut(kv, "=")
				if !ok {
					continue
				}
				switch k {
				case "server_id":
					b.ServerID = v
				case "scheme":
					if v == "https" {
						b.Scheme = v
					}
				case "http_port":
					b.HTTPPort, _ = strconv.Atoi(v)
				}
			}
		case *dnsmessage.AResource:
			ip := net.IP(body.A[:]).String()
			b.IPs = append(b.IPs, ip)
		}
	}
	if len(b.IPs) == 0 && src != nil && src.IP != nil {
		b.IPs = append(b.IPs, src.IP.String())
	}
	if b.ServerID == "" {
		return nil
	}
	return b
}

func mapValues(m map[string]*HubBeacon) []HubBeacon {
	out := make([]HubBeacon, 0, len(m))
	for _, v := range m {
		out = append(out, *v)
	}
	return out
}

func shortID(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}
