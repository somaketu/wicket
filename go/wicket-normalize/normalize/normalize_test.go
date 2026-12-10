package normalize

import (
	"strings"
	"testing"
)

func sampleXML() string {
	return `<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host>
    <address addr="192.168.56.14" addrtype="ipv4"/>
    <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac"/>
    <hostnames><hostname name="lab01.example.local"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.9p1"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="nginx" version="1.18.0"/>
      </port>
      <port protocol="tcp" portid="999">
        <state state="filtered"/>
      </port>
    </ports>
  </host>
  <host>
    <address addr="192.168.56.201" addrtype="ipv4"/>
    <hostnames></hostnames>
    <ports></ports>
  </host>
  <host>
    <address addr="192.168.56.15" addrtype="ipv4"/>
    <hostnames><hostname name="nohost"/></hostnames>
    <ports><extraports state="closed"/></ports>
  </host>
</nmaprun>`
}

func TestParseNmapXML(t *testing.T) {
	recs, err := ParseNmapXML(strings.NewReader(sampleXML()))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("want 1 host record (hosts without ports skipped), got %d", len(recs))
	}
	h := recs[0]
	if h.IP != "192.168.56.14" {
		t.Errorf("IP = %q, want 192.168.56.14 (MAC address must not win)", h.IP)
	}
	if h.Hostname != "lab01.example.local" {
		t.Errorf("Hostname = %q", h.Hostname)
	}
	if len(h.Ports) != 3 {
		t.Fatalf("want 3 ports, got %d", len(h.Ports))
	}
	if h.Ports[0].Service != "ssh" || h.Ports[0].Product != "OpenSSH" ||
		h.Ports[0].Version != "8.9p1" {
		t.Errorf("port 22 record wrong: %+v", h.Ports[0])
	}
	if h.Ports[2].State != "filtered" || h.Ports[2].Service != "" {
		t.Errorf("port 999 record wrong: %+v", h.Ports[2])
	}
}

func TestParseNmapXMLRejectsGarbage(t *testing.T) {
	if _, err := ParseNmapXML(strings.NewReader("<not-xml")); err == nil {
		t.Fatal("want error for malformed XML, got nil")
	}
}

func TestToJSONLine(t *testing.T) {
	recs, _ := ParseNmapXML(strings.NewReader(sampleXML()))
	line, err := ToJSONLine(recs[0])
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := `"ip":"192.168.56.14"`
	if !strings.Contains(line, want) {
		t.Fatalf("JSON line missing %s: %s", want, line)
	}
}
