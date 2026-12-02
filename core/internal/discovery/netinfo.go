package discovery

import (
	"net"
	"sort"
	"strings"
)

var virtualIfaceKeywords = []string{
	"docker", "veth", "br-", "tailscale", "clash", "utun", "tun", "tap",
	"wsl", "vethernet", "vmware", "vbox", "virtualbox", "zerotier", "wireguard", "npcap", "loopback",
}

// IsVirtualInterface returns true if the interface name looks like a VPN TUN, Docker bridge, or VM adapter.
func IsVirtualInterface(name string) bool {
	lower := strings.ToLower(name)
	for _, kw := range virtualIfaceKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

// DetectLANIPs enumerates physical RFC1918 IPv4 addresses while filtering out loopback and VPN/container virtual NICs.
func DetectLANIPs() []net.IP {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}

	type candidate struct {
		ip       net.IP
		priority int
	}
	var list []candidate
	seen := make(map[string]bool)

	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		isVirt := IsVirtualInterface(iface.Name)
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			ip4 := ip.To4()
			if ip4 == nil || ip4.IsLoopback() || !ip4.IsPrivate() {
				continue
			}
			s := ip4.String()
			if seen[s] {
				continue
			}
			seen[s] = true

			prio := 50
			if isVirt {
				prio = 100 // only fallback if no physical NIC exists
			} else if ip4[0] == 192 && ip4[1] == 168 {
				prio = 10
			} else if ip4[0] == 10 {
				prio = 20
			} else {
				prio = 30
			}
			list = append(list, candidate{ip: ip4, priority: prio})
		}
	}

	// Keep physical NICs only when at least one physical NIC exists.
	hasPhysical := false
	for _, c := range list {
		if c.priority < 100 {
			hasPhysical = true
			break
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].priority != list[j].priority {
			return list[i].priority < list[j].priority
		}
		return list[i].ip.String() < list[j].ip.String()
	})

	var out []net.IP
	for _, c := range list {
		if hasPhysical && c.priority >= 100 {
			continue
		}
		out = append(out, c.ip)
	}
	return out
}
