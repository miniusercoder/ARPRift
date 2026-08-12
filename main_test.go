//go:build linux

package main

import (
	"encoding/binary"
	"testing"
)

func TestParseIPv4Range(t *testing.T) {
	tests := []struct {
		input string
		first uint32
		last  uint32
	}{
		{"192.0.2.0/24", 0xc0000200, 0xc00002ff},
		{"192.0.2.10-192.0.2.20", 0xc000020a, 0xc0000214},
		{"192.0.2.42", 0xc000022a, 0xc000022a},
	}

	for _, test := range tests {
		t.Run(test.input, func(t *testing.T) {
			got, err := parseIPv4Range(test.input)
			if err != nil {
				t.Fatal(err)
			}
			if got.first != test.first || got.last != test.last {
				t.Fatalf("got %#v, want {%#x %#x}", got, test.first, test.last)
			}
		})
	}
}

func TestParseIPv4RangeRejectsInvalidInput(t *testing.T) {
	for _, input := range []string{"", "2001:db8::/64", "192.0.2.20-192.0.2.10", "nope"} {
		if _, err := parseIPv4Range(input); err == nil {
			t.Errorf("parseIPv4Range(%q) unexpectedly succeeded", input)
		}
	}
}

func TestMakeARPReply(t *testing.T) {
	requesterMAC := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	request := make([]byte, ethernetHeaderLen+arpPacketLen)
	for i := range 6 {
		request[i] = 0xff
	}
	copy(request[6:12], requesterMAC)
	binary.BigEndian.PutUint16(request[12:14], etherTypeARP)
	arp := request[ethernetHeaderLen:]
	binary.BigEndian.PutUint16(arp[0:2], 1)
	binary.BigEndian.PutUint16(arp[2:4], etherTypeIPv4)
	arp[4], arp[5] = 6, 4
	binary.BigEndian.PutUint16(arp[6:8], arpRequest)
	copy(arp[8:14], requesterMAC)
	copy(arp[14:18], []byte{192, 0, 2, 1})
	copy(arp[24:28], []byte{192, 0, 2, 42})

	reserved, _ := parseIPv4Range("192.0.2.0/24")
	factory := macFactory{1, 2, 3}
	reply, ok := makeARPReply(request, reserved, factory)
	if !ok {
		t.Fatal("request was ignored")
	}
	replyARP := reply[ethernetHeaderLen:]

	if string(reply[0:6]) != string(requesterMAC) {
		t.Errorf("wrong Ethernet destination: %x", reply[0:6])
	}
	if string(reply[6:12]) != string(replyARP[8:14]) {
		t.Errorf("Ethernet and ARP source MAC differ: %x != %x", reply[6:12], replyARP[8:14])
	}
	if reply[6]&0x03 != 0x02 {
		t.Errorf("MAC is not locally administered unicast: %x", reply[6:12])
	}
	if binary.BigEndian.Uint16(replyARP[6:8]) != arpReply {
		t.Errorf("wrong ARP opcode: %d", binary.BigEndian.Uint16(replyARP[6:8]))
	}
	if got := replyARP[14:18]; string(got) != string([]byte{192, 0, 2, 42}) {
		t.Errorf("wrong sender IP: %v", got)
	}
	if got := replyARP[24:28]; string(got) != string([]byte{192, 0, 2, 1}) {
		t.Errorf("wrong target IP: %v", got)
	}
}

func TestMakeARPReplyIgnoresOutsideRange(t *testing.T) {
	request := make([]byte, ethernetHeaderLen+arpPacketLen)
	binary.BigEndian.PutUint16(request[12:14], etherTypeARP)
	arp := request[ethernetHeaderLen:]
	binary.BigEndian.PutUint16(arp[0:2], 1)
	binary.BigEndian.PutUint16(arp[2:4], etherTypeIPv4)
	arp[4], arp[5] = 6, 4
	binary.BigEndian.PutUint16(arp[6:8], arpRequest)
	copy(arp[24:28], []byte{198, 51, 100, 1})

	reserved, _ := parseIPv4Range("192.0.2.0/24")
	if _, ok := makeARPReply(request, reserved, macFactory{}); ok {
		t.Fatal("outside-range request was answered")
	}
}

func TestMACFactoryIsStablePerIP(t *testing.T) {
	factory := macFactory{1, 2, 3, 4}
	first := factory.forIP(1)
	if first != factory.forIP(1) {
		t.Fatal("MAC changed for the same IP")
	}
	if first == factory.forIP(2) {
		t.Fatal("two IPs received the same MAC")
	}
}
