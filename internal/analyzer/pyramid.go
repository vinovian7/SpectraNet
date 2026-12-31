package analyzer

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"spectra/internal/model"
)

// Konstanta 6 level Pyramid of Pain (David Bianco)
const (
	PainLevelHashValues           = "Hash Values"
	PainLevelIPAddresses          = "IP Addresses"
	PainLevelDomainNames          = "Domain Names"
	PainLevelNetworkHostArtifacts = "Network/Host Artifacts"
	PainLevelTools                = "Tools"
	PainLevelTTPs                 = "TTPs"
)

// PainDifficultyByScore mengembalikan label tingkat kesulitan untuk penyerang (Trivial - Tough!)
func PainDifficultyByScore(score int) string {
	switch score {
	case 1:
		return "Trivial"
	case 2:
		return "Easy"
	case 3:
		return "Simple"
	case 4:
		return "Annoying"
	case 5:
		return "Challenging"
	case 6:
		return "Tough!"
	default:
		return "Unknown"
	}
}

// ClassifyPainLevel memetakan setiap ThreatIndicator ke level Pyramid of Pain (1-6)
func ClassifyPainLevel(ind *model.ThreatIndicator) {
	if ind == nil {
		return
	}

	idUpper := strings.ToUpper(ind.ID)
	titleLower := strings.ToLower(ind.Title)
	evLower := strings.ToLower(ind.Evidence)
	mitreLower := strings.ToLower(ind.MitreAttack)

	// Jika sudah diklasifikasikan eksplisit (misal dari Multi-Stage TTP), pastikan difficulty sinkron
	if ind.PainScore >= 1 && ind.PainScore <= 6 && ind.PainLevel != "" {
		ind.PainDifficulty = PainDifficultyByScore(ind.PainScore)
		return
	}

	// 1. Multi-Stage TTP Correlation -> Level 6 (TTPs)
	if strings.Contains(idUpper, "MULTISTAGE") || strings.Contains(titleLower, "multi-stage ttp") {
		setPain(ind, 6, PainLevelTTPs)
		return
	}

	// 2. Tools & Scanner/Framework Fingerprints -> Level 5 (Tools)
	if strings.Contains(titleLower, "sqlmap") ||
		strings.Contains(titleLower, "nikto") ||
		strings.Contains(titleLower, "nmap") ||
		strings.Contains(titleLower, "masscan") ||
		strings.Contains(titleLower, "metasploit") ||
		strings.Contains(titleLower, "cobalt strike") ||
		strings.Contains(titleLower, "web shell") ||
		strings.Contains(titleLower, "webshell") ||
		strings.Contains(titleLower, "download cradle") ||
		strings.Contains(evLower, "sqlmap") ||
		strings.Contains(evLower, "nikto") ||
		strings.Contains(evLower, "nmap") {
		setPain(ind, 5, PainLevelTools)
		return
	}

	// 3. Hash Values (SHA-256 / Payload Hash) -> Level 1 (Hash Values)
	if strings.Contains(idUpper, "HASH") ||
		strings.Contains(titleLower, "sha-256") ||
		strings.Contains(titleLower, "sha256") ||
		strings.Contains(titleLower, "payload hash") ||
		strings.Contains(evLower, "sha-256:") ||
		strings.Contains(evLower, "md5:") {
		setPain(ind, 1, PainLevelHashValues)
		return
	}

	// 4. Domain Names (Suspicious DNS / DGA / C2 Domain) -> Level 3 (Domain Names)
	if strings.EqualFold(ind.Protocol, "DNS") ||
		strings.Contains(idUpper, "DNS") ||
		strings.Contains(titleLower, "dns") ||
		strings.Contains(titleLower, "dga") ||
		strings.Contains(titleLower, "domain") {
		setPain(ind, 3, PainLevelDomainNames)
		return
	}

	// 5. Network/Host Artifacts (SQLi, Path Traversal, High-Entropy, Log4Shell, XSS, Artifacts) -> Level 4
	if strings.Contains(titleLower, "log4shell") ||
		strings.Contains(titleLower, "jndi") ||
		strings.Contains(titleLower, "sql injection") ||
		strings.Contains(titleLower, "sqli") ||
		strings.Contains(titleLower, "path traversal") ||
		strings.Contains(titleLower, "local file inclusion") ||
		strings.Contains(titleLower, "entropy") ||
		strings.Contains(titleLower, "xss") ||
		strings.Contains(titleLower, "struts") ||
		strings.Contains(titleLower, "spring4shell") ||
		strings.Contains(titleLower, "cleartext") ||
		strings.Contains(titleLower, "xml-rpc") {
		setPain(ind, 4, PainLevelNetworkHostArtifacts)
		return
	}

	// 6. IP Addresses (Attacker IP / Port Scan IP / Malicious Port IP) -> Level 2
	if strings.Contains(idUpper, "PORT-SCAN") ||
		strings.Contains(idUpper, "IOC-PORT-") ||
		strings.Contains(titleLower, "port scan") ||
		strings.Contains(titleLower, "port scanning") ||
		strings.Contains(titleLower, "port activity") ||
		strings.Contains(titleLower, "tor darknet") {
		setPain(ind, 2, PainLevelIPAddresses)
		return
	}

	// 7. TTPs (MITRE ATT&CK behavioral techniques: Execution, Credential Access, C2, dll.) -> Level 6
	if strings.Contains(titleLower, "shell") ||
		strings.Contains(titleLower, "cmd.exe") ||
		strings.Contains(titleLower, "powershell") ||
		strings.Contains(titleLower, "credential") ||
		strings.Contains(titleLower, "shellshock") ||
		strings.Contains(mitreLower, "t1059") ||
		strings.Contains(mitreLower, "t1003") ||
		strings.Contains(mitreLower, "t1190") ||
		strings.Contains(mitreLower, "t1071") {
		setPain(ind, 6, PainLevelTTPs)
		return
	}

	// Fallback default berdasarkan ketersediaan payload/IP
	if ind.EvidenceHex != "" || ind.Entropy > 0 {
		setPain(ind, 4, PainLevelNetworkHostArtifacts)
	} else {
		setPain(ind, 2, PainLevelIPAddresses)
	}
}

func setPain(ind *model.ThreatIndicator, score int, level string) {
	ind.PainScore = score
	ind.PainLevel = level
	ind.PainDifficulty = PainDifficultyByScore(score)
}

// BuildPyramidSummary menghitung distribusi jumlah temuan IOC pada 6 tingkat Pyramid of Pain
func BuildPyramidSummary(indicators []model.ThreatIndicator) model.PyramidSummary {
	var summary model.PyramidSummary

	for i := range indicators {
		switch indicators[i].PainScore {
		case 1:
			summary.HashValues++
		case 2:
			summary.IPAddresses++
		case 3:
			summary.DomainNames++
		case 4:
			summary.NetworkHostArtifacts++
		case 5:
			summary.Tools++
		case 6:
			summary.TTPs++
		}
		summary.Total++
		if indicators[i].PainScore > summary.HighestPainScore {
			summary.HighestPainScore = indicators[i].PainScore
			summary.HighestPainLevel = indicators[i].PainLevel
		}
	}

	if summary.HighestPainLevel == "" {
		summary.HighestPainLevel = "None"
	}

	return summary
}

// correlateMultiStageTTPs mendeteksi Source IP yang memicu lebih dari 1 taktik MITRE berbeda
// dan menghasilkan indikator korelasi Active Multi-Stage TTP (Level 6 - TTPs).
func correlateMultiStageTTPs(indicators []model.ThreatIndicator) ([]model.ThreatIndicator, []string) {
	type ipTracker struct {
		tactics  map[string]bool
		mitreIDs map[string]bool
		targetIP string
		lastSeen time.Time
	}

	trackers := make(map[string]*ipTracker)
	for _, ind := range indicators {
		if ind.SrcIP == "" || ind.MitreTactic == "" {
			continue
		}
		tr, exists := trackers[ind.SrcIP]
		if !exists {
			tr = &ipTracker{
				tactics:  make(map[string]bool),
				mitreIDs: make(map[string]bool),
				targetIP: ind.DstIP,
				lastSeen: ind.Timestamp,
			}
			trackers[ind.SrcIP] = tr
		}
		tr.tactics[ind.MitreTactic] = true
		if ind.MitreAttack != "" {
			tid := strings.TrimSpace(strings.Split(ind.MitreAttack, " - ")[0])
			if tid != "" {
				tr.mitreIDs[tid] = true
			}
		}
		if tr.targetIP == "" && ind.DstIP != "" {
			tr.targetIP = ind.DstIP
		}
		if ind.Timestamp.After(tr.lastSeen) {
			tr.lastSeen = ind.Timestamp
		}
	}

	var multiStageIPs []string
	var correlated []model.ThreatIndicator

	for srcIP, tr := range trackers {
		if len(tr.tactics) <= 1 {
			continue
		}
		multiStageIPs = append(multiStageIPs, srcIP)
	}
	sort.Strings(multiStageIPs)

	for _, srcIP := range multiStageIPs {
		tr := trackers[srcIP]

		var tacticList []string
		for t := range tr.tactics {
			tacticList = append(tacticList, t)
		}
		sort.Strings(tacticList)

		var mitreList []string
		for m := range tr.mitreIDs {
			mitreList = append(mitreList, m)
		}
		sort.Strings(mitreList)

		ts := tr.lastSeen
		if ts.IsZero() {
			ts = time.Now()
		}

		mitreStr := "T1190 / T1059 / T1071 - Active Multi-Stage TTP"
		if len(mitreList) > 0 {
			mitreStr = fmt.Sprintf("%s - Active Multi-Stage TTP", strings.Join(mitreList, ", "))
		}

		correlated = append(correlated, model.ThreatIndicator{
			ID:             fmt.Sprintf("IOC-TTP-MULTISTAGE-%s", srcIP),
			Timestamp:      ts,
			Title:          fmt.Sprintf("Active Multi-Stage TTP — Kill Chain Terkoordinasi (%s)", srcIP),
			Description:    fmt.Sprintf("Host %s diklasifikasikan sebagai Active Multi-Stage TTP karena memicu %d taktik MITRE ATT&CK berbeda (%s) dalam satu sesi serangan.", srcIP, len(tacticList), strings.Join(tacticList, " → ")),
			Severity:       model.SeverityCritical,
			MitreTactic:    "Multi-Stage Kill Chain",
			MitreAttack:    mitreStr,
			SrcIP:          srcIP,
			DstIP:          tr.targetIP,
			Protocol:       "MULTI",
			Evidence:       fmt.Sprintf("Correlated Tactics (%d): %s", len(tacticList), strings.Join(tacticList, ", ")),
			Recommendation: fmt.Sprintf("KRITIS: Isolasi host penyerang %s segera dan blokir di firewall perimeter. Serangan multi-tahap aktif menandakan eskalasi kill chain penuh.", srcIP),
			ScoreWeight:    35,
			PainLevel:      PainLevelTTPs,
			PainScore:      6,
			PainDifficulty: PainDifficultyByScore(6),
		})
	}

	return correlated, multiStageIPs
}
