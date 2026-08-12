//go:build linux

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
)

const (
	ethernetHeaderLen = 14
	arpPacketLen      = 28
	etherTypeARP      = 0x0806
	etherTypeIPv4     = 0x0800
	arpRequest        = 1
	arpReply          = 2
)

type ipv4Range struct {
	first uint32
	last  uint32
}

func main() {
	ifaceName := flag.String("interface", "", "network interface to use (required)")
	rangeText := flag.String("range", "", "IPv4 CIDR, START-END, or a single IPv4 address (required)")
	flag.Parse()

	if *ifaceName == "" || *rangeText == "" {
		flag.Usage()
		os.Exit(2)
	}

	reserved, err := parseIPv4Range(*rangeText)
	if err != nil {
		log.Fatalf("invalid -range: %v", err)
	}

	iface, err := net.InterfaceByName(*ifaceName)
	if err != nil {
		log.Fatalf("interface %q: %v", *ifaceName, err)
	}

	macs, err := newMACFactory()
	if err != nil {
		log.Fatalf("initialize random MAC generator: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Printf("reserving %s on %s", *rangeText, iface.Name)
	if err := serve(ctx, iface.Index, reserved, macs); err != nil {
		log.Fatal(err)
	}
}

func serve(ctx context.Context, interfaceIndex int, reserved ipv4Range, macs macFactory) error {
	protocol := int(hostToNetwork16(etherTypeARP))
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, protocol)
	if err != nil {
		return fmt.Errorf("open AF_PACKET socket (CAP_NET_RAW or root is required): %w", err)
	}
	defer syscall.Close(fd)

	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{
		Protocol: uint16(protocol),
		Ifindex:  interfaceIndex,
	}); err != nil {
		return fmt.Errorf("bind packet socket: %w", err)
	}

	// A timeout lets the loop notice SIGINT/SIGTERM even when the network is idle.
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 1}); err != nil {
		return fmt.Errorf("set receive timeout: %w", err)
	}

	buffer := make([]byte, 2048)
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}

		n, _, err := syscall.Recvfrom(fd, buffer, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
				continue
			}
			return fmt.Errorf("receive packet: %w", err)
		}

		reply, ok := makeARPReply(buffer[:n], reserved, macs)
		if !ok {
			continue
		}

		destination := [8]byte{}
		copy(destination[:6], reply[0:6])
		if err := syscall.Sendto(fd, reply, 0, &syscall.SockaddrLinklayer{
			Protocol: uint16(protocol),
			Ifindex:  interfaceIndex,
			Halen:    6,
			Addr:     destination,
		}); err != nil {
			return fmt.Errorf("send ARP reply: %w", err)
		}
	}
}

func makeARPReply(frame []byte, reserved ipv4Range, macs macFactory) ([]byte, bool) {
	if len(frame) < ethernetHeaderLen+arpPacketLen {
		return nil, false
	}
	arp := frame[ethernetHeaderLen:]
	if binary.BigEndian.Uint16(frame[12:14]) != etherTypeARP ||
		binary.BigEndian.Uint16(arp[0:2]) != 1 || // Ethernet hardware
		binary.BigEndian.Uint16(arp[2:4]) != etherTypeIPv4 ||
		arp[4] != 6 || arp[5] != 4 ||
		binary.BigEndian.Uint16(arp[6:8]) != arpRequest {
		return nil, false
	}

	targetIP := binary.BigEndian.Uint32(arp[24:28])
	if !reserved.contains(targetIP) {
		return nil, false
	}

	fakeMAC := macs.forIP(targetIP)
	reply := make([]byte, ethernetHeaderLen+arpPacketLen)

	// Ethernet: send directly back to the requester's ARP hardware address.
	copy(reply[0:6], arp[8:14])
	copy(reply[6:12], fakeMAC[:])
	binary.BigEndian.PutUint16(reply[12:14], etherTypeARP)

	// ARP: the requested IP is claimed by the same MAC as the Ethernet source.
	replyARP := reply[ethernetHeaderLen:]
	binary.BigEndian.PutUint16(replyARP[0:2], 1)
	binary.BigEndian.PutUint16(replyARP[2:4], etherTypeIPv4)
	replyARP[4] = 6
	replyARP[5] = 4
	binary.BigEndian.PutUint16(replyARP[6:8], arpReply)
	copy(replyARP[8:14], fakeMAC[:])
	copy(replyARP[14:18], arp[24:28])
	copy(replyARP[18:24], arp[8:14])
	copy(replyARP[24:28], arp[14:18])

	return reply, true
}

func parseIPv4Range(value string) (ipv4Range, error) {
	if prefix, err := netip.ParsePrefix(value); err == nil {
		if !prefix.Addr().Is4() {
			return ipv4Range{}, fmt.Errorf("IPv6 is not supported")
		}
		prefix = prefix.Masked()
		first := ipv4ToUint32(prefix.Addr())
		hostMask := ^uint32(0) >> prefix.Bits()
		return ipv4Range{first: first, last: first | hostMask}, nil
	}

	for i := 0; i < len(value); i++ {
		if value[i] != '-' {
			continue
		}
		first, firstErr := parseIPv4(value[:i])
		last, lastErr := parseIPv4(value[i+1:])
		if firstErr != nil || lastErr != nil {
			return ipv4Range{}, fmt.Errorf("expected START-END with valid IPv4 addresses")
		}
		if first > last {
			return ipv4Range{}, fmt.Errorf("range start must not exceed range end")
		}
		return ipv4Range{first: first, last: last}, nil
	}

	ip, err := parseIPv4(value)
	if err != nil {
		return ipv4Range{}, fmt.Errorf("expected CIDR, START-END, or one IPv4 address")
	}
	return ipv4Range{first: ip, last: ip}, nil
}

func parseIPv4(value string) (uint32, error) {
	addr, err := netip.ParseAddr(value)
	if err != nil || !addr.Is4() {
		return 0, fmt.Errorf("invalid IPv4 address %q", value)
	}
	return ipv4ToUint32(addr), nil
}

func ipv4ToUint32(addr netip.Addr) uint32 {
	bytes := addr.As4()
	return binary.BigEndian.Uint32(bytes[:])
}

func (r ipv4Range) contains(ip uint32) bool {
	return ip >= r.first && ip <= r.last
}

type macFactory [32]byte

func newMACFactory() (macFactory, error) {
	var factory macFactory
	_, err := rand.Read(factory[:])
	return factory, err
}

func (factory macFactory) forIP(ip uint32) [6]byte {
	input := make([]byte, len(factory)+4)
	copy(input, factory[:])
	binary.BigEndian.PutUint32(input[len(factory):], ip)
	hash := sha256.Sum256(input)
	mac := [6]byte(hash[:6])
	mac[0] = (mac[0] | 0x02) & 0xfe // locally administered, unicast
	return mac
}

func hostToNetwork16(value uint16) uint16 {
	var networkBytes [2]byte
	binary.BigEndian.PutUint16(networkBytes[:], value)
	return binary.NativeEndian.Uint16(networkBytes[:])
}
