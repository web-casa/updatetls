package report

import (
	"fmt"
	"strings"
)

const (
	MiPingSchemaVersion = "updatetls.miping.v1"
	MiPingStandardRef   = "GB/T 39786-2021 & GM/T 0115-2021"
	MiPingDisclaimerZH  = "本密评辅助自查映射仅基于主机与协议客观技术取证整理，依据 GB/T 39786-2021 / GM/T 0115-2021，不输出非权威百分制分数，亦不替代具备商用密码检测资质机构的正式密评结论。"
	MiPingDisclaimerEN  = "Technical self-check evidence mapping aligned to GB/T 39786-2021 & GM/T 0115-2021. Produces objective observations only (no synthetic percentage grade) and does NOT substitute for a formal accredited Commercial Cryptography Application Security Assessment (MiPing)."
)

// ShouldBuildMiPing reports whether a report warrants attaching the optional MiPingAssessment block
// without changing legacy non-GM international audit outputs.
func ShouldBuildMiPing(r *HostAuditReport, explicitPolicy string) bool {
	if r == nil {
		return false
	}
	pol := strings.ToLower(strings.TrimSpace(explicitPolicy))
	if pol == "" {
		pol = strings.ToLower(strings.TrimSpace(r.EvaluatedPolicy))
	}
	if pol == "gmt-tlcp" || pol == "gmt-pqc-dual" {
		return true
	}
	for _, f := range r.Findings {
		cat := strings.ToLower(f.Category)
		if strings.Contains(cat, "gm/t") || strings.Contains(cat, "xinchuang") {
			return true
		}
	}
	if r.Xinchuang != nil {
		if r.Xinchuang.CPUVendor != "" || len(r.Xinchuang.PKCS11Modules) > 0 || len(r.Xinchuang.SDFMiddleware) > 0 || len(r.Xinchuang.PCIAccelerators) > 0 || len(r.Xinchuang.SM4Drivers) > 0 || len(r.Xinchuang.SM3Drivers) > 0 {
			return true
		}
	}
	return false
}

// BuildMiPingAssessment constructs an honest, conservative GB/T 39786 / GM/T 0115 technical evidence map
// directly from Findings and Xinchuang host metadata (must be called BEFORE ApplyRedaction so IDs stay synchronized).
func BuildMiPingAssessment(r *HostAuditReport) *MiPingAssessment {
	if r == nil {
		return nil
	}

	var (
		netAuthVerifiedIDs []string
		netAuthUnverIDs    []string
		netAuthGapIDs      []string
		netIntegOKIDs      []string
		netIntegGapIDs     []string
		netConfOKIDs       []string
		netConfGapIDs      []string
		sshIDs             []string
		sshPQIDs           []string
		devIDs             []string
		gmHybridVerified    bool
		fipsMLKEMVerified   bool
		fipsMLKEMUnverified bool
		gmClassicalLive     bool
	)

	for _, f := range r.Findings {
		cat := strings.ToLower(strings.TrimSpace(f.Category))
		hasGM := hasExactCanonicalAlgorithm(f.AlgorithmsFound, canonicalGMTransportSuites)
		hasGMHybrid := hasExactCanonicalAlgorithm(f.AlgorithmsFound, canonicalGMHybridPQC)
		hasFIPS := hasExactCanonicalAlgorithm(f.AlgorithmsFound, canonicalFIPSMLKEM768OrHigher)

		switch {
		case strings.HasPrefix(cat, "live endpoint") && strings.Contains(cat, "ssh"):
			sshIDs = append(sshIDs, f.ID)
			if f.EvidenceState == "observed_live" {
				sshPQIDs = append(sshPQIDs, f.ID)
			}

		case strings.HasPrefix(cat, "live endpoint"):
			if f.EvidenceKind == "negotiated" && hasGM {
				gmClassicalLive = true
				netIntegOKIDs = append(netIntegOKIDs, f.ID)
				netConfOKIDs = append(netConfOKIDs, f.ID)
				if f.CertVerifyStatus == "verified" {
					netAuthVerifiedIDs = append(netAuthVerifiedIDs, f.ID)
					if hasGMHybrid {
						gmHybridVerified = true
					}
				} else {
					netAuthUnverIDs = append(netAuthUnverIDs, f.ID)
				}
			} else if f.EvidenceKind == "negotiated" {
				if f.EvidenceState == "observed_live" && hasFIPS {
					if f.CertVerifyStatus == "verified" {
						fipsMLKEMVerified = true
					} else {
						fipsMLKEMUnverified = true
					}
				}
				netAuthGapIDs = append(netAuthGapIDs, f.ID)
				netIntegGapIDs = append(netIntegGapIDs, f.ID)
				netConfGapIDs = append(netConfGapIDs, f.ID)
			} else if strings.Contains(cat, "gm/t") && f.EvidenceKind == "advertised" {
				// Pure-Go wire observation (ServerHello only, no full handshake or cert verify)
				netAuthUnverIDs = append(netAuthUnverIDs, f.ID)
			}

		case strings.EqualFold(strings.TrimSpace(f.Category), "GM/T Certificate"):
			if strings.Contains(strings.ToLower(f.EvidenceLabel), "invalid") || strings.Contains(strings.ToLower(f.EvidenceLabel), "violation") || f.EvidenceState == "classical_only" {
				netAuthGapIDs = append(netAuthGapIDs, f.ID)
			} else {
				// Structurally valid PEM is NOT cryptographically verified (Codex P0-1)
				netAuthUnverIDs = append(netAuthUnverIDs, f.ID)
			}

		case strings.Contains(cat, "kernel crypto") || strings.Contains(cat, "xinchuang"):
			devIDs = append(devIDs, f.ID)
		default:
			// Include mapped Tongsuo / GmSSL / openHiTLS processes as device-layer crypto evidence
			lowName := strings.ToLower(f.Name + " " + f.Version + " " + f.EvidenceDetail)
			if strings.Contains(lowName, "tongsuo") || strings.Contains(lowName, "gmssl") || strings.Contains(lowName, "openhitls") || strings.Contains(lowName, "hitls") {
				devIDs = append(devIDs, f.ID)
			}
		}
	}

	// NET-01: Identity authentication (server cert verified -> at most evidence_partial because client mTLS isn't proven)
	net01 := MiPingControl{
		ControlID:  "NET-01",
		Layer:      "网络和通信安全",
		Title:      "通信双方身份鉴别（SM2 证书 / 双证书架构）",
		TitleEn:    "Peer Identity Authentication (SM2 / TLCP Dual-Cert)",
		Status:     "manual_review_required",
		ManualNote: "客户端被动探针仅验证服务端证书链，无法单独证明通信双方双向身份鉴别（mTLS）与证书吊销状态，须结合业务架构人工复核。",
	}
	if len(netAuthGapIDs) > 0 {
		net01.Status = "gap_detected"
		net01.EvidenceIDs = dedupeIDs(append(netAuthGapIDs, netAuthVerifiedIDs...))
		net01.Summary = fmt.Sprintf("发现 %d 项非国密端点或国密证书结构/角色违规项。", len(netAuthGapIDs))
		net01.GapReason = "存在未协商国密身份鉴别或双证书 KeyUsage/密钥分离不合规的观测证据。"
	} else if len(netAuthVerifiedIDs) > 0 {
		net01.Status = "evidence_partial"
		net01.EvidenceIDs = dedupeIDs(append(netAuthVerifiedIDs, netAuthUnverIDs...))
		net01.Summary = fmt.Sprintf("已通过 Tongsuo 完成 %d 项服务端 SM2 证书链实网验签；客户端双向身份鉴别仍须人工复核。", len(netAuthVerifiedIDs))
	} else if len(netAuthUnverIDs) > 0 {
		net01.Status = "manual_review_required"
		net01.EvidenceIDs = dedupeIDs(netAuthUnverIDs)
		net01.Summary = fmt.Sprintf("仅收集到 %d 项未验签线缆观测或静态 PEM 结构检查结果，尚无密码学验签通过证据。", len(netAuthUnverIDs))
	} else {
		net01.Summary = "未对任何国密端点或 SM2 证书执行实测（可使用 --target tlcp://... 或 --gm-sign-cert/--gm-enc-cert 补充取证）。"
	}

	// NET-02: Integrity protection (SM3 / SM4-GCM / SM4-CCM)
	net02 := MiPingControl{
		ControlID:  "NET-02",
		Layer:      "网络和通信安全",
		Title:      "通信数据完整性保护（SM3 / SM4-GCM / SM4-CCM）",
		TitleEn:    "Transport Data Integrity (SM3 / SM4-GCM / SM4-CCM)",
		Status:     "manual_review_required",
		ManualNote: "单次握手验证仅代表被测端口实际协商的套件，需结合全量端口清查与服务端配置核验未开放弱套件。",
	}
	if len(netIntegGapIDs) > 0 {
		net02.Status = "gap_detected"
		net02.EvidenceIDs = dedupeIDs(append(netIntegGapIDs, netIntegOKIDs...))
		net02.Summary = fmt.Sprintf("发现 %d 项实测端点未协商 SM3/SM4-GCM/SM4-CCM 商密完整性保护套件。", len(netIntegGapIDs))
		net02.GapReason = "被测通信通道未使用商用密码完整性保护套件。"
	} else if len(netIntegOKIDs) > 0 {
		net02.Status = "evidence_observed"
		net02.EvidenceIDs = dedupeIDs(netIntegOKIDs)
		net02.Summary = fmt.Sprintf("在 %d 项实测通道中观测到 SM3 / SM4-GCM / SM4-CCM 商密完整性套件协商。", len(netIntegOKIDs))
	} else {
		net02.Summary = "尚未执行国密通信通道实测，无法确认传输层完整性保护算法。"
	}

	// NET-03: Confidentiality protection (SM4 + weak protocol exclusion)
	net03 := MiPingControl{
		ControlID:  "NET-03",
		Layer:      "网络和通信安全",
		Title:      "通信数据机密性保护（SM4 加密与弱协议排除）",
		TitleEn:    "Transport Confidentiality (SM4 & Weak Protocol Exclusion)",
		Status:     "manual_review_required",
		ManualNote: "须结合配置审计或负向协议探测确认服务端已关闭 SSLv3 / TLS 1.0 / TLS 1.1 与非合规弱加密套件。",
	}
	if len(netConfGapIDs) > 0 {
		net03.Status = "gap_detected"
		net03.EvidenceIDs = dedupeIDs(append(netConfGapIDs, netConfOKIDs...))
		net03.Summary = fmt.Sprintf("发现 %d 项实测端点未协商 SM4 商密对称加密套件。", len(netConfGapIDs))
		net03.GapReason = "被测通道未使用 SM4 商用密码加密。"
	} else if len(netConfOKIDs) > 0 {
		net03.Status = "evidence_observed"
		net03.EvidenceIDs = dedupeIDs(netConfOKIDs)
		net03.Summary = fmt.Sprintf("在 %d 项实测通道中观测到 SM4-GCM / SM4-CCM / SM4-CBC 加密协商。", len(netConfOKIDs))
	} else {
		net03.Summary = "尚未执行国密通信通道实测，无法确认传输层机密性算法。"
	}

	// NET-04: Remote management channel
	net04 := MiPingControl{
		ControlID:  "NET-04",
		Layer:      "网络和通信安全",
		Title:      "远程运维与管理通道密码保护（SSH / 堡垒机 / 管控口）",
		TitleEn:    "Remote Management Channel Cryptography (SSH / Admin)",
		Status:     "manual_review_required",
		ManualNote: "密评要求对 SSH/Web 管控及堡垒机通道采用合规商用密码保护（如国密 VPN/国密堡垒机或国密 SSH），须人工核查运维网络边界。",
	}
	if len(sshIDs) > 0 {
		net04.Status = "evidence_partial"
		net04.EvidenceIDs = dedupeIDs(sshIDs)
		net04.Summary = fmt.Sprintf("已观测 %d 项 SSH 远程管理通道（其中 %d 项通告后量子 KEX）；标准 OpenSSH 不含国密算法，需核验是否经由国密堡垒机/VPN 接入。", len(sshIDs), len(sshPQIDs))
	} else {
		net04.Summary = "未指定 SSH 管理端口探测（可使用 --target ssh://127.0.0.1:22 补充观测），并需人工核查国密堡垒机/VPN 通道。"
	}

	// DEV-01: Device & Compute crypto modules (ALWAYS manual_review_required per Codex P0-1)
	dev01 := MiPingControl{
		ControlID:   "DEV-01",
		Layer:       "设备和计算安全",
		Title:       "主机密码模块、国密算法库与硬件加速支撑",
		TitleEn:     "Host Crypto Modules, GM Libraries & Hardware Support",
		Status:      "manual_review_required",
		EvidenceIDs: dedupeIDs(devIDs),
		ManualNote:  "内核算法注册、国密共享库或密码卡 PCI 存在性均不能代替《商用密码产品认证证书》及密码模块安全等级人工核查。",
	}
	if len(devIDs) > 0 {
		dev01.Summary = fmt.Sprintf("已采集 %d 项主机内核/国密库/硬件只读元数据作为技术参考证据；须人工核验所用密码产品型号与认证证书有效性。", len(devIDs))
	} else {
		dev01.Summary = "未在主机只读扫描中发现国密内核算法、国密共享库或密码硬件线索；请人工核验实际部署的商用密码产品与认证证书。"
	}

	// Independent two-track summaries (GM commercial crypto vs Post-Quantum readiness)
	gmTrack := MiPingTrackSummary{
		Track:  "gm-commercial",
		Status: "manual_review_required",
		Detail: "尚未完成实网国密通道验签观测。",
	}
	if len(netAuthGapIDs) > 0 {
		gmTrack.Status = "gap_detected"
		gmTrack.Detail = fmt.Sprintf("检测到 %d 项国密通道或双证书不合规线索，请逐项核查。", len(netAuthGapIDs))
	} else if len(netAuthVerifiedIDs) > 0 {
		gmTrack.Status = "evidence_partial"
		gmTrack.Detail = fmt.Sprintf("已完成 %d 项服务端国密通道（TLCP 1.1 / RFC 8998）实网验签；双向鉴别与系统级密评仍须人工复核。", len(netAuthVerifiedIDs))
	} else if gmClassicalLive || len(netAuthUnverIDs) > 0 {
		gmTrack.Status = "manual_review_required"
		gmTrack.Detail = "观测到国密线缆/静态证书线索，但尚未完成可信 CA 密码学验签。"
	}

	pqcTrack := MiPingTrackSummary{
		Track:  "pqc-readiness",
		Status: "manual_review_required",
		Detail: "经典 SM2/TLCP 1.1 与 RFC 8998 均不抗量子；尚未观测到后量子混合握手（关注 NGCC 2027 标准或评估 FIPS ML-KEM / Tongsuo curveSM2MLKEM768）。",
	}
	if gmHybridVerified && fipsMLKEMVerified {
		pqcTrack.Status = "evidence_observed"
		pqcTrack.Detail = "同时观测到 Tongsuo 实验性国密混合后量子（curveSM2MLKEM768，非 NGCC 最终标准）与国际 FIPS 203 ML-KEM 实网验证。"
	} else if gmHybridVerified {
		pqcTrack.Status = "evidence_partial"
		pqcTrack.Detail = "观测到 Tongsuo 8.5+ 实验性 curveSM2MLKEM768 混合后量子握手（属实现特定实验方案，非 NGCC 最终标准或 FIPS 认证）。"
	} else if fipsMLKEMVerified {
		pqcTrack.Status = "evidence_observed"
		pqcTrack.Detail = "国际 TLS 端点已完成证书验签并实测验证 FIPS 203 ML-KEM 混合握手；国内国密轨道仍需关注 NGCC 2025–2027 新一代商用密码标准化进展。"
	} else if fipsMLKEMUnverified {
		pqcTrack.Status = "evidence_partial"
		pqcTrack.Detail = "国际 TLS 端点观测到 FIPS 203 ML-KEM 混合密钥交换协商，但对端证书未通过可信 CA 验签（未认证握手，请核验证书链）。"
	}

	return &MiPingAssessment{
		Schema:       MiPingSchemaVersion,
		Standard:     MiPingStandardRef,
		Disclaimer:   MiPingDisclaimerZH,
		DisclaimerEn: MiPingDisclaimerEN,
		Tracks:       []MiPingTrackSummary{gmTrack, pqcTrack},
		Controls:     []MiPingControl{net01, net02, net03, net04, dev01},
	}
}

func dedupeIDs(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
