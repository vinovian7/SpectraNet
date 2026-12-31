package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"spectra/internal/model"
)

func TestSTIX21PainLevelAndHTMLDossierPyramid(t *testing.T) {
	res := model.AnalysisResult{
		TargetFileName:   "test_pyramid.pcap",
		SHA256Checksum:   "abcdef1234567890",
		AnalyzedAt:       time.Now(),
		AnalysisDuration: "1.25 ms",
		ThreatScore:      100,
		ThreatLevel:      model.SeverityCritical,
		PyramidSummary: model.PyramidSummary{
			HashValues:           1,
			IPAddresses:          1,
			DomainNames:          1,
			NetworkHostArtifacts: 1,
			Tools:                1,
			TTPs:                 1,
			Total:                6,
			HighestPainScore:     6,
			HighestPainLevel:     "TTPs",
		},
		MultiStageTTPIPs: []string{"10.0.0.5"},
		Indicators: []model.ThreatIndicator{
			{
				ID:             "IOC-TTP-MULTISTAGE-10.0.0.5",
				Timestamp:      time.Now(),
				Title:          "Active Multi-Stage TTP (10.0.0.5)",
				Description:    "Correlated multi-stage attack",
				Severity:       model.SeverityCritical,
				MitreTactic:    "Multi-Stage Kill Chain",
				MitreAttack:    "T1190, T1059.004 - Active Multi-Stage TTP",
				SrcIP:          "10.0.0.5",
				DstIP:          "192.168.1.100",
				Protocol:       "MULTI",
				Evidence:       "Correlated Tactics",
				ScoreWeight:    35,
				PainLevel:      "TTPs",
				PainScore:      6,
				PainDifficulty: "Tough!",
			},
		},
	}

	stixBytes, err := GenerateSTIX21Bundle(res)
	if err != nil {
		t.Fatalf("GenerateSTIX21Bundle failed: %v", err)
	}
	stixStr := string(stixBytes)
	if !strings.Contains(stixStr, `"x-spectra-pain-level"`) {
		t.Fatalf("expected x-spectra-pain-level in STIX 2.1 output, got:\n%s", stixStr)
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal(stixBytes, &parsed); err != nil {
		t.Fatalf("STIX output is not valid JSON: %v", err)
	}

	tmpHTML := filepath.Join(t.TempDir(), "dossier.html")
	if err := GenerateTacticalHTMLDossier(res, tmpHTML); err != nil {
		t.Fatalf("GenerateTacticalHTMLDossier failed: %v", err)
	}
	htmlBytes, err := os.ReadFile(tmpHTML)
	if err != nil {
		t.Fatalf("ReadFile dossier failed: %v", err)
	}
	htmlStr := string(htmlBytes)
	if !strings.Contains(htmlStr, "PYRAMID OF PAIN") || !strings.Contains(htmlStr, "ACTIVE MULTI-STAGE TTP") {
		t.Fatalf("expected Pyramid of Pain and Multi-Stage TTP sections in HTML dossier")
	}
}
