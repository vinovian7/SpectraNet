package analyzer

import (
	"strings"
	"testing"
	"time"

	"spectra/internal/model"
)

func TestPyramidClassificationAndSummary(t *testing.T) {
	indicators := []model.ThreatIndicator{
		{ID: "IOC-HASH-BIN-1", Title: "Executable Payload SHA-256 Hash Detected", Protocol: "TCP", Evidence: "SHA-256: deadbeef"},
		{ID: "IOC-RECON-PORT-SCAN", Title: "Active TCP Port Scanning / Sweep", Protocol: "TCP", MitreTactic: "Reconnaissance"},
		{ID: "IOC-DNS-EXFILTRATION", Title: "Suspicious DNS Data Exfiltration / Tunneling", Protocol: "DNS", MitreTactic: "Exfiltration"},
		{ID: "IOC-UNION SELECT", Title: "SQL Injection Attempt (UNION SELECT)", Protocol: "HTTP", MitreTactic: "Initial Access"},
		{ID: "IOC-SQLMAP", Title: "Automated Exploitation Scanner (sqlmap)", Protocol: "HTTP", MitreTactic: "Reconnaissance"},
		{ID: "IOC-_BIN_SH", Title: "Unix Shell Invocation Payload (/bin/sh)", Protocol: "HTTP", MitreTactic: "Execution", MitreAttack: "T1059.004 - Unix Shell"},
	}

	for i := range indicators {
		ClassifyPainLevel(&indicators[i])
	}

	wantScores := []int{1, 2, 3, 4, 5, 6}
	wantLevels := []string{
		PainLevelHashValues,
		PainLevelIPAddresses,
		PainLevelDomainNames,
		PainLevelNetworkHostArtifacts,
		PainLevelTools,
		PainLevelTTPs,
	}

	for i, ind := range indicators {
		if ind.PainScore != wantScores[i] || ind.PainLevel != wantLevels[i] {
			t.Errorf("indicator[%d] (%s): got L%d %q, want L%d %q", i, ind.Title, ind.PainScore, ind.PainLevel, wantScores[i], wantLevels[i])
		}
	}

	summary := BuildPyramidSummary(indicators)
	if summary.HashValues != 1 || summary.IPAddresses != 1 || summary.DomainNames != 1 ||
		summary.NetworkHostArtifacts != 1 || summary.Tools != 1 || summary.TTPs != 1 || summary.Total != 6 {
		t.Fatalf("unexpected PyramidSummary: %+v", summary)
	}
	if summary.HighestPainScore != 6 || summary.HighestPainLevel != PainLevelTTPs {
		t.Fatalf("unexpected highest pain: L%d %s", summary.HighestPainScore, summary.HighestPainLevel)
	}
}

func TestMultiStageTTPCorrelationAndRAGBoost(t *testing.T) {
	eng := NewEngine()
	now := time.Now()

	// Simulasikan 1 IP (10.9.9.9) memicu 2 taktik berbeda level MEDIUM (Nikto Recon + Cleartext Password Credential Access)
	// Tanpa korelasi: 10 + 10 = 20 (MEDIUM). Dengan korelasi Active Multi-Stage TTP: +35 CRITICAL = 55 (HIGH).
	packets := []model.ParsedPacket{
		{
			Index:     1,
			Timestamp: now,
			SrcIP:     "10.9.9.9",
			DstIP:     "192.168.1.50",
			SrcPort:   40001,
			DstPort:   80,
			Protocol:  "HTTP",
			Length:    120,
			Payload:   []byte("GET / HTTP/1.1\r\nUser-Agent: Nikto/2.1.6\r\n\r\n"),
		},
		{
			Index:     2,
			Timestamp: now.Add(time.Second),
			SrcIP:     "10.9.9.9",
			DstIP:     "192.168.1.50",
			SrcPort:   40002,
			DstPort:   80,
			Protocol:  "HTTP",
			Length:    120,
			Payload:   []byte("POST /login HTTP/1.1\r\n\r\nuser=admin&password=secret123"),
		},
	}

	res := eng.Analyze("multistage_test.pcap", "0123456789abcdef", packets, 240, now)

	if len(res.MultiStageTTPIPs) != 1 || res.MultiStageTTPIPs[0] != "10.9.9.9" {
		t.Fatalf("expected MultiStageTTPIPs=[10.9.9.9], got %v", res.MultiStageTTPIPs)
	}

	foundMulti := false
	for _, ind := range res.Indicators {
		if strings.Contains(ind.Title, "Active Multi-Stage TTP") {
			foundMulti = true
			if ind.PainScore != 6 || ind.PainLevel != PainLevelTTPs {
				t.Errorf("multi-stage indicator pain mismatch: L%d %s", ind.PainScore, ind.PainLevel)
			}
		}
	}
	if !foundMulti {
		t.Fatalf("expected Active Multi-Stage TTP indicator in result")
	}

	if res.ThreatScore != 55 {
		t.Fatalf("expected boosted RAG ThreatScore 55 (10+10+35), got %d", res.ThreatScore)
	}
	if res.PyramidSummary.TTPs < 1 || res.PyramidSummary.Tools < 1 || res.PyramidSummary.NetworkHostArtifacts < 1 {
		t.Fatalf("unexpected PyramidSummary counts: %+v", res.PyramidSummary)
	}
}
