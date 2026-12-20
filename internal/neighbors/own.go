package neighbors

import (
	"net"
	"os"
	"strings"
)

// DNServ's own neighbor table.
//
// On a Docker bridge network DNServ's interface is one end of a veth pair
// and its table only holds Docker's gateway, so the helper container has
// to read the host's table instead. When DNServ has its own address on
// the network (a macvlan or ipvlan network, as on a NAS, or no container
// at all), devices talk to DNServ directly: its own table holds every
// device that asks it anything, and the host's table may hold only the
// few the host itself talks to. ReadOwn reads DNServ's own table and
// keeps only the rows learned on such a LAN interface.

// lanLink reports whether neighbors learned on l are devices on the
// network: an interface that can broadcast (so not a tunnel or
// WireGuard), isn't loopback, and isn't Docker's plumbing (a veth pair,
// or a Docker bridge when DNServ runs on the host itself).
func lanLink(l Link) bool {
	if l.Flags&uint32(net.FlagLoopback) != 0 || l.Flags&uint32(net.FlagBroadcast) == 0 {
		return false
	}
	switch l.Kind {
	case "veth", "vxlan", "wireguard", "tun", "dummy":
		return false
	}
	return !strings.HasPrefix(l.Name, "docker") && !strings.HasPrefix(l.Name, "br-")
}

// LANInterfaces lists the interfaces whose neighbors ReadOwn keeps.
func LANInterfaces() (map[string]bool, error) {
	links, err := readLinks()
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, l := range links {
		if lanLink(l) {
			out[l.Name] = true
		}
	}
	return out, nil
}

// ReadOwn reads this network namespace's neighbor table, keeping only
// rows on a LAN interface. It returns nothing (and no error) on a Docker
// bridge network.
func ReadOwn() ([]Entry, error) {
	lan, err := LANInterfaces()
	if err != nil || len(lan) == 0 {
		return nil, err
	}
	all, err := readNetlink()
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, e := range tidy(all) {
		if lan[e.Dev] {
			out = append(out, e)
		}
	}
	return out, nil
}

// OwnAddress reports whether DNServ has its own address on the network,
// so its own table sees every device and the helper isn't needed: a
// macvlan or ipvlan interface, or not running in a container at all. It
// errs towards false, so an unusual container network keeps the helper.
func OwnAddress() bool {
	links, err := readLinks()
	if err != nil {
		return false
	}
	_, docker := os.Stat("/.dockerenv")
	_, podman := os.Stat("/run/.containerenv")
	inContainer := docker == nil || podman == nil
	for _, l := range links {
		if !lanLink(l) {
			continue
		}
		if l.Kind == "macvlan" || l.Kind == "ipvlan" || !inContainer {
			return true
		}
	}
	return false
}
