// Package normalize converts security tool output into WICKET's unified JSON
// records. Go was chosen for this layer because the projectdiscovery toolchain
// (nuclei, subfinder, dnsx, httpx) is Go-native and emits JSONL we must join,
// and because static Go binaries drop into WSL2 with zero runtime deps.
//
// Streaming design: nmap output can be megabytes; we decode element-by-element
// instead of loading the whole document.
package normalize

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
)

// PortRecord is one (port, protocol, state, service) tuple.
type PortRecord struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	State    string `json:"state"`
	Service  string `json:"service,omitempty"`
	Product  string `json:"product,omitempty"`
	Version  string `json:"version,omitempty"`
}

// HostRecord is the unified per-host finding record used across WICKET
// (storage schema, reporting, and agent context all consume this shape).
type HostRecord struct {
	IP       string       `json:"ip,omitempty"`
	Hostname string       `json:"hostname,omitempty"`
	Ports    []PortRecord `json:"ports"`
}

// internal mirror of the nmap XML subset we consume.
type nmapRun struct {
	Hosts []nmapHost `xml:"host"`
}

type nmapHost struct {
	Addresses []nmapAddress `xml:"address"`
	Hostname  struct {
		Name string `xml:"name,attr"`
	} `xml:"hostnames>hostname"`
	Ports struct {
		PortList []nmapPort `xml:"port"`
	} `xml:"ports"`
}

type nmapAddress struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type nmapPort struct {
	PortID   int    `xml:"portid,attr"`
	Protocol string `xml:"protocol,attr"`
	State    struct {
		State string `xml:"state,attr"`
	} `xml:"state"`
	Service struct {
		Name    string `xml:"name,attr"`
		Product string `xml:"product,attr"`
		Version string `xml:"version,attr"`
	} `xml:"service"`
}

// ParseNmapXML reads an nmap XML report and returns unified host records.
// Hosts with no ports (e.g. host-only ping results) are skipped; empty
// service fields are omitted by the JSON tags.
func ParseNmapXML(r io.Reader) ([]HostRecord, error) {
	var run nmapRun
	dec := xml.NewDecoder(r)
	dec.Strict = true
	if err := dec.Decode(&run); err != nil {
		return nil, fmt.Errorf("parsing nmap XML: %w", err)
	}

	records := make([]HostRecord, 0, len(run.Hosts))
	for _, h := range run.Hosts {
		rec := HostRecord{Ports: make([]PortRecord, 0, len(h.Ports.PortList))}
		for _, a := range h.Addresses {
			if a.AddrType == "ipv4" || a.AddrType == "ipv6" {
				if rec.IP == "" {
					rec.IP = a.Addr
				}
			} else if a.AddrType == "mac" {
				continue
			}
		}
		rec.Hostname = strings.TrimSpace(h.Hostname.Name)
		if rec.IP == "" && rec.Hostname == "" {
			continue
		}
		for _, p := range h.Ports.PortList {
			rec.Ports = append(rec.Ports, PortRecord{
				Port:     p.PortID,
				Protocol: p.Protocol,
				State:    p.State.State,
				Service:  p.Service.Name,
				Product:  p.Service.Product,
				Version:  p.Service.Version,
			})
		}
		if len(rec.Ports) == 0 {
			continue
		}
		records = append(records, rec)
	}
	return records, nil
}

// ToJSONLine renders one record as compact JSON (JSONL-friendly).
func ToJSONLine(h HostRecord) (string, error) {
	b, err := json.Marshal(h)
	if err != nil {
		return "", fmt.Errorf("marshaling host record: %w", err)
	}
	return string(b), nil
}
