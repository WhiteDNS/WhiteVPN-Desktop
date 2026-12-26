package filternetdiag

import "github.com/v7lthronyx1/filternet/pkg/filternet"

type ScanMode string

const (
	ModePreflight ScanMode = "preflight"
	ModeQuick     ScanMode = "quick"
	ModeFull      ScanMode = "full"
)

type ProgressEvent struct {
	Phase     string `json:"phase"`
	Completed int    `json:"completed"`
	Total     int    `json:"total"`
	Message   string `json:"message"`
	Running   bool   `json:"running"`
}

type ParsedSummary struct {
	Version              string   `json:"version"`
	Region               string   `json:"region"`
	Score                int      `json:"score"`
	Severity             string   `json:"severity"`
	Verdict              string   `json:"verdict"`
	Evasion              string   `json:"evasion"`
	HeadlineEN           string   `json:"headlineEn"`
	HeadlineFA           string   `json:"headlineFa"`
	FindingsEN           []string `json:"findingsEn"`
	FindingsFA           []string `json:"findingsFa"`
	Flags                []string `json:"flags"`
	IsClean              bool     `json:"isClean"`
	SNIReset             bool     `json:"sniReset"`
	InlineHTTP302        bool     `json:"inlineHttp302"`
	AntiFragTrap         bool     `json:"antiFragTrap"`
	CaseSensitiveSNI     bool     `json:"caseSensitiveSni"`
	HTTPSRRStripped      bool     `json:"httpsRrStripped"`
	QUICBlocked          bool     `json:"quicBlocked"`
	DoTBlocked           bool     `json:"dotBlocked"`
	DomainDoHBlocked     bool     `json:"domainDohBlocked"`
	BareIPDoHWorks       bool     `json:"bareIpDohWorks"`
	DNSPoisoned          bool     `json:"dnsPoisoned"`
	AltPortsBlocked      bool     `json:"altPortsBlocked"`
	AllEncryptedDNSBlock bool     `json:"allEncryptedDnsBlocked"`
	CloudflareReachable  bool     `json:"cloudflareReachable"`
	CloudflareHTTPCode   int      `json:"cloudflareHttpCode"`
	FastlyStalledCount   int      `json:"fastlyStalledCount"`
	CloudBlockedCount    int      `json:"cloudBlockedCount"`
	CloudTotalCount      int      `json:"cloudTotalCount"`
	WorkingDoH           []string `json:"workingDoh"`
	WorkingDoT           []string `json:"workingDot"`
	WorkingEvasions      []string `json:"workingEvasions"`
	BlockedEvasions      []string `json:"blockedEvasions"`
	RecommendedDNS       string   `json:"recommendedDns"`
	RecommendedFragment  string   `json:"recommendedFragment"`
	SpeedDomesticMbps    float64  `json:"speedDomesticMbps"`
	SpeedForeignMbps     float64  `json:"speedForeignMbps"`
	SpeedRatio           float64  `json:"speedRatio"`
	HasSpeed             bool     `json:"hasSpeed"`
	DurationMs           int64    `json:"durationMs"`
	ScannedAt            string   `json:"scannedAt"`
	IsPartial            bool     `json:"isPartial"`
	Cached               bool     `json:"cached"`
	NetworkFingerprint   string   `json:"networkFingerprint"`
	VPNActiveWarning     bool     `json:"vpnActiveWarning"`
}

type Recommendation struct {
	EnableFragment         bool     `json:"enableFragment"`
	FragmentMicroSplit     bool     `json:"fragmentMicroSplit"`
	DisableAutoECH         bool     `json:"disableAutoEch"`
	DNSMode                string   `json:"dnsMode"`
	DoHURL                 string   `json:"dohUrl"`
	DoTEndpoint            string   `json:"dotEndpoint"`
	DeprioritizeUDP        bool     `json:"deprioritizeUdp"`
	PreferPort443          bool     `json:"preferPort443"`
	SuggestEmergencyEngine bool     `json:"suggestEmergencyEngine"`
	ReasonsEN              []string `json:"reasonsEn"`
	ReasonsFA              []string `json:"reasonsFa"`
}

type State struct {
	Status           string          `json:"status"`
	Region           string          `json:"region"`
	Mode             string          `json:"mode"`
	Progress         ProgressEvent   `json:"progress"`
	Summary          *ParsedSummary  `json:"summary,omitempty"`
	Recommendation   *Recommendation `json:"recommendation,omitempty"`
	Error            string          `json:"error,omitempty"`
	CanExportHTML    bool            `json:"canExportHtml"`
	VPNActiveWarning bool            `json:"vpnActiveWarning"`
}

type ScanOutcome struct {
	Summary        ParsedSummary
	Recommendation Recommendation
	Report         *filternet.Report
}

func IdleState() State {
	return State{
		Status: "idle",
		Region: "ir",
		Mode:   string(ModeQuick),
	}
}
