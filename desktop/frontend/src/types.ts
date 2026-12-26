export type RuntimeStatusName = "disconnected" | "connecting" | "connected" | "stopping" | "failed";
export type RuntimeType = "" | "masterdns" | "v2ray";

export interface ConnectionProfile {
  publicOnly?: boolean;
  credentialRequired?: boolean;
  id: string;
  name: string;
  importType: ImportType;
  domain: string;
  encryptionKey: string;
  encryptionMethod: number;
  resolverProfileId: string;
}

export type ImportType = "masterdns" | "stormdns";

export interface ResolverProfile {
  id: string;
  name: string;
  resolverText: string;
  resolverSource?: string;
  resolverFile?: string;
  resolverCount?: number;
  resolverPreview?: string[] | null;
  resolverInvalidCount?: number;
}

export type V2RayProtocol = "vless" | "vmess" | "trojan" | "shadowsocks" | "hysteria2" | "anytls" | "wireguard" | "socks" | "http";

export interface V2RayProfile {
  publicOnly?: boolean;
  credentialRequired?: boolean;
  credentialsReady?: boolean;
  id: string;
  name: string;
  subscriptionId: string;
  protocol: V2RayProtocol;
  server: string;
  serverPort: number;
  uuid: string;
  password: string;
  alterId: number;
  security: string;
  flow: string;
  packetEncoding: string;
  network: string;
  tls: boolean;
  sni: string;
  alpn: string;
  allowInsecure: boolean;
  utlsFingerprint: string;
  certFingerprint: string;
  echConfigList: string;
  reality: boolean;
  realityPublicKey: string;
  realityShortId: string;
  transportPath: string;
  transportHost: string;
  serviceName: string;
  xhttpMode: string;
  xhttpExtra: string;
  webSocketEarlyData: number;
  webSocketEarlyDataHeader: string;
  username: string;
  shadowsocksMethod: string;
  uot: boolean;
  uotVersion: number;
  hysteriaAuth: string;
  hysteriaUdpIdleTimeout: number;
  hysteriaMasquerade: string;
  httpHeaders: string;
  wireGuardSecretKey: string;
  wireGuardLocalAddresses: string;
  wireGuardPeerPublicKey: string;
  wireGuardPreSharedKey: string;
  wireGuardAllowedIps: string;
  wireGuardKeepAlive: number;
  wireGuardMtu: number;
  wireGuardReserved: string;
  wireGuardNoKernelTun: boolean;
  wireGuardDomainStrategy: string;
  outboundSettings: string;
  streamSettings: string;
}

export interface V2RaySettingsProfile {
  id: string;
  name: string;
  listenIp: string;
  allowLan: boolean;
  listenPort: number;
  inboundType: string;
  setSystemProxy: boolean;
  tunEnabled: boolean;
  tunMtu: number;
  tunIpv6: boolean;
  tunInterfaceName: string;
  iranRoutingEnabled: boolean;
  logLevel: string;
}

export interface V2RaySubscription {
  publicOnly?: boolean;
  credentialRequired?: boolean;
  displayUrl?: string;
  id: string;
  name: string;
  url: string;
  lastUpdatedAt: string;
  lastError: string;
  importedCount: number;
  allowInsecureTls: boolean;
  // The stored configuration body itself stays in Go.
  inline?: boolean;
  localConfig?: boolean;
}

export interface WarpSettings {
  name: string;
  server: string;
  port: number;
  noise: boolean;
}

export interface V2RayPingResult {
  profileId: string;
  endpoint: string;
  ok: boolean;
  latencyMs: number;
  message: string;
  downloadBytesPerSecond: number;
  speedTestBytes: number;
  speedTestDurationMs: number;
  speedOk: boolean;
  realDelayMs: number;
  delayOk: boolean;
  speedMessage: string;
  delayMessage: string;
}

export interface ConnectionTestResolver {
  endpoint: string;
  uploadMtu: number;
  downloadMtu: number;
  uploadMtuChars: number;
}

export interface ConnectionTestResult {
  profileId: string;
  ok: boolean;
  latencyMs: number;
  message: string;
  resolver: string;
  resolvers: ConnectionTestResolver[];
}

export interface V2RayDuplicateRemovalResult {
  state: AppState;
  removed: number;
}

export interface V2RayWhiteIPImportResult {
  state: AppState;
  imported: number;
  whiteIpCount: number;
  sourceProfileCount: number;
}

export interface V2RayWhiteIPGenerateResult {
  configText: string;
  generated: number;
  whiteIpCount: number;
  sourceProfileCount: number;
}

export interface SettingsProfile {
  publicOnly?: boolean;
  credentialRequired?: boolean;
  id: string;
  name: string;
  importType: ImportType;
  listenIp: string;
  listenPort: number;
  socks5Authentication: boolean;
  socksUsername: string;
  socksPassword: string;
  singBoxEnabled: boolean;
  singBoxInboundType: string;
  singBoxSetSystemProxy: boolean;
  stormDnsListenIp: string;
  stormDnsListenPort: number;
  localDnsEnabled: boolean;
  localDnsPort: number;
  balancingStrategy: number;
  uploadDuplication: number;
  downloadDuplication: number;
  uploadCompression: number;
  downloadCompression: number;
  baseEncodeData: boolean;
  minUploadMtu: number;
  minDownloadMtu: number;
  maxUploadMtu: number;
  maxDownloadMtu: number;
  mtuTestRetriesResolvers: number;
  mtuTestTimeoutResolvers: number;
  mtuTestParallelismResolvers: number;
  mtuStartupLossVerifyEnabled: boolean;
  mtuStartupLossVerifySamples: number;
  mtuStartupLossVerifyMaxLossPercent: number;
  mtuStartupLossVerifyCandidates: number;
  mtuRecheckEnabled: boolean;
  mtuRecheckIntervalMinutes: number;
  mtuTestRetriesLogs: number;
  mtuTestTimeoutLogs: number;
  mtuTestParallelismLogs: number;
  connectionStartupMode: string;
  autoRemoveLowMtuServers: boolean;
  saveMtuServersToFile: boolean;
  mtuServersFileName: string;
  mtuServersFileFormat: string;
  mtuUsingSectionSeparatorText: string;
  mtuRemovedServerLogFormat: string;
  mtuAddedServerLogFormat: string;
  mtuReactiveAddedServerLogFormat: string;
  sessionInitRacingCount: number;
  rxTxWorkers: number;
  tunnelProcessWorkers: number;
  tunnelPacketTimeoutSeconds: number;
  dispatcherIdlePollIntervalSeconds: number;
  txChannelSize: number;
  rxChannelSize: number;
  resolverUdpConnectionPoolSize: number;
  streamQueueInitialCapacity: number;
  orphanQueueInitialCapacity: number;
  dnsResponseFragmentStoreCapacity: number;
  maxActiveStreams: number;
  localHandshakeTimeoutSeconds: number;
  socksUdpAssociateReadTimeoutSeconds: number;
  clientTerminalStreamRetentionSeconds: number;
  clientCancelledSetupRetentionSeconds: number;
  sessionInitRetryBaseSeconds: number;
  sessionInitRetryStepSeconds: number;
  sessionInitRetryLinearAfter: number;
  sessionInitRetryMaxSeconds: number;
  sessionInitBusyRetryIntervalSeconds: number;
  startupMode: string;
  pingWatchdogSeconds: number;
  logLevel: string;
}

export interface ConnectionProgress {
  phase: string;
  percent: number;
  completed: number;
  total: number;
  valid: number;
  rejected: number;
}

export interface ResolverRuntimeState {
  activeResolvers: string[] | null;
  standbyResolvers: string[] | null;
  validResolvers: string[] | null;
  resolverDetails: ResolverRuntimeDetail[] | null;
  totalCount: number;
  activeCount: number;
  standbyCount: number;
  validCount: number;
  rejectedCount: number;
  pendingCount: number;
  activeComplete: boolean;
  standbyComplete: boolean;
  validComplete: boolean;
}

export interface ResolverRuntimeDetail {
  resolver: string;
  domain: string;
  status: string;
  active: boolean;
  valid: boolean;
  uploadMtu: number;
  downloadMtu: number;
  uploadMtuChars: number;
  lastEvent: string;
  cause: string;
}

export interface TrafficStats {
  downloadBytes: number;
  uploadBytes: number;
  downloadSpeedBytesPerSecond: number;
  uploadSpeedBytesPerSecond: number;
  totalDataUsageBytes: number;
}

export interface CloudflarePingResult {
  ok: boolean;
  target: string;
  proxy: string;
  latencyMs: number;
  message: string;
}

export interface ProxyCountryLookupResult {
  ok: boolean;
  ip: string;
  countryCode: string;
  proxy: string;
  message: string;
}

export interface RuntimeStatus {
  sessionId?: string;
  sessionGeneration?: number;
  connectionPhase?: string;
  releasePending?: boolean;
  activeSourceId?: string;
  // Set when the connection runs through an engine profile instead of a subscription.
  engineProfileId?: string;
  fragmentMode?: "full" | "fragments-only" | "normal";
  adaptiveStage?: string;
  status: RuntimeStatusName;
  engine: string;
  runtimeType: RuntimeType;
  message: string;
  activeConnectionId: string;
  listenIp: string;
  listenPort: number;
  proxyProtocol: "socks" | "http" | "";
  localProxyIp: string;
  publicProxyIp: string;
  frontingIp: string;
  // Whether the machine has been pointed at the local proxy.
  systemProxy: boolean;
  // The machine is still pointed at this app's proxy after the engine carrying
  // it has stopped. Separate from systemProxy because the connection being down
  // and the machine being given back are different facts.
  systemProxyStranded: boolean;
  // The node carrying traffic, and where its own name says it is.
  nodeName: string;
  nodeCountryCode: string;
  // That node is dialled with ECH, its own or automatic.
  nodeEch: boolean;
  // The address the internet sees traffic coming from. Not publicProxyIp,
  // which is where this machine's own proxy can be reached on the LAN.
  exitIp: string;
  // Where traffic is measured to actually leave from. It can disagree with
  // nodeCountryCode, and when it does this one is the true one.
  exitCountryCode: string;
  // Whether the measurement has been attempted, so one that found nothing can
  // be told from one still running.
  exitChecked: boolean;
  resolverMtuScanPaused: boolean;
  autoProfilePresetId: string;
  autoProfileName: string;
  progress: ConnectionProgress;
  resolverState: ResolverRuntimeState;
  stats: TrafficStats;
  trafficMonitorMessage: string;
  logs: string[];
  masterDnsLogs: string[];
  v2rayLogs: string[];
}

export interface RuntimeLogEntry {
  runtimeType: RuntimeType;
  line: string;
}

export interface FirewallStatus {
  enabled: boolean;
  supported: boolean;
  name: string;
  message: string;
}

export interface AppState {
  selectedConnectionProfileId: string;
  selectedResolverProfileId: string;
  selectedSettingsProfileId: string;
  selectedV2RayProfileId: string;
  selectedV2RaySettingsId: string;
  // The subscription the VPN connects through; the built-in catalogue by default.
  selectedSubscriptionId: string;
  theme: string;
  connectionProfiles: ConnectionProfile[];
  resolverProfiles: ResolverProfile[];
  settingsProfiles: SettingsProfile[];
  v2rayProfiles: V2RayProfile[];
  v2raySubscriptions: V2RaySubscription[];
  v2raySettingsProfiles: V2RaySettingsProfile[];
  whiteDNSVPNFrontingIps: string[];
  whiteVpn: WhiteVPNSettings;
  runtime: RuntimeStatus;
}

export interface ConnectionImportResult {
  state: AppState;
  imported: number;
}

export interface V2RayImportResult {
  state: AppState;
  imported: number;
}

export interface V2RaySubscriptionRefreshResult {
  state: AppState;
  subscription: V2RaySubscription;
  ok: boolean;
  message: string;
  imported: number;
  removed: number;
}

export interface ValidatorResolverProfileInput {
  endpoint: string;
  host: string;
  port: number;
}

export interface ValidatorResolverProfileRequest {
  results: ValidatorResolverProfileInput[];
}

export interface ResolverImportResult {
  state: AppState;
  profile: ResolverProfile;
  imported: number;
  skipped: number;
}

export interface ResolverPreviewPage {
  resolvers: string[];
  offset: number;
  limit: number;
  total: number;
  hasMore: boolean;
}

export interface ResolverTextValidation {
  normalizedResolvers: string[];
  invalidEntries: string[];
  normalizedText: string;
  isValid: boolean;
}

export type ScannerStatus = "idle" | "running" | "cancelled" | "completed" | "failed";
export type ValidatorStatus = ScannerStatus;
export type ParallelTestStatus = "idle" | "running" | "cancelled" | "completed" | "failed";

export interface ValidatorEndpointInput {
  host: string;
  port: number;
  sni?: string;
}

export interface ValidatorOptions {
  retries: number;
  timeoutMillis: number;
  workerCount: number;
  adaptiveLimit?: number;
  httpPaths?: string[];
  dnsQuestion?: string;
  enableUdp: boolean;
  enableQuic: boolean;
  enableDns: boolean;
  enableWebSocket: boolean;
  allowInsecureCert: boolean;
}

export interface ValidatorRequest {
  mode: string;
  endpoints: ValidatorEndpointInput[];
  options: ValidatorOptions;
}

export interface ValidatorRangeOption {
  range: string;
  hostCount: number;
}

export interface ValidatorRangeImportResult {
  ranges: ValidatorRangeOption[];
  invalid: string[];
  invalidCount: number;
  duplicateCount: number;
  totalCount: number;
}

export interface ValidatorRangeRequest {
  mode: string;
  ranges: string[];
  port?: number;
  ports?: number[];
  sni?: string;
  options: ValidatorOptions;
}

export interface ScannerStartRequest {
  connectionProfileId: string;
  scanParallel: number;
}

export interface ScannerState {
  status: ScannerStatus;
  mode: string;
  paused: boolean;
  phase: string;
  message: string;
  selectedConnectionProfileId: string;
  inputFileName: string;
  scanParallel: number;
  bootstrapResolverCount: number;
  restartAvailable: boolean;
  autoRestart: boolean;
  scannedResolverCount: number;
  total: number;
  completed: number;
  valid: number;
  rejected: number;
  invalid: number;
  duplicates: number;
  validResolvers: string[];
  error: string;
  startedAt: number;
  finishedAt: number;
}

export interface ValidatorState {
  status: ValidatorStatus;
  paused: boolean;
  mode: string;
  total: number;
  completed: number;
  retained: number;
  ready: number;
  bestScore: number;
  gradeAPlus: number;
  gradeA: number;
  gradeB: number;
  gradeC: number;
  gradeF: number;
  ports?: number[];
  results: ValidatorResult[];
  resultsFileName?: string;
  resultsFilePath?: string;
  resultsFileRows: number;
  resultsFilePart: number;
  resultsFileCount: number;
  requestedWorkers: number;
  effectiveWorkers: number;
  workerCeiling: number;
  pressureEvents: number;
  error: string;
  startedAt: number;
  finishedAt: number;
  options: ValidatorOptions;
  appendResults?: boolean;
}

export interface ValidatorResult {
  endpoint: string;
  host: string;
  port: number;
  tcp: boolean;
  tls: boolean;
  http: boolean;
  webSocket: boolean;
  udp: boolean;
  quic: boolean;
  dns: boolean;
  rttMs: number;
  jitterMs: number;
  packetLoss: number;
  stability: number;
  score: number;
  grade: string;
  classification: string;
  confidence: number;
  falsePositive: boolean;
  reasons: string[];
  errors?: string[];
  rawJson?: string;
}

export interface ValidatorResultFile {
  name: string;
  runName?: string;
  part: number;
  path?: string;
  sizeBytes: number;
  rows: number;
  status: string;
  mode: string;
  total: number;
  completed: number;
  retained: number;
  ready: number;
  bestScore: number;
  startedAt: number;
  finishedAt: number;
  modifiedAt: number;
  resultsFileName?: string;
}

export interface ParallelTestCandidateResult {
  id: string;
  name: string;
  status: string;
  stability: number;
  rttMs: number;
  score: number;
  startDurationMs: number;
  downloadBytesPerSecond: number;
  speedTestBytes: number;
  speedTestDurationMs: number;
  speedTestError: string;
  error: string;
}

export interface ParallelTestPresetOption {
  id: string;
  name: string;
  category: string;
  saved: boolean;
  settings: SettingsProfile;
}

export interface ParallelTestState {
  status: ParallelTestStatus;
  phase: string;
  message: string;
  total: number;
  completed: number;
  running: number;
  resolverTarget: number;
  resolvers: string[];
  candidates: ParallelTestCandidateResult[];
  winnerPresetId: string;
  winnerPresetName: string;
  error: string;
  startedAt: number;
  finishedAt: number;
}

export type LegacyImportOffer = {
  available: boolean;
  profiles: number;
  subscriptions: number;
  frontingIps: number;
  sourcePath: string;
};

export type DNSPrivacyMode = "automatic" | "doh" | "dot";
export type SplitTunnelMode = "off" | "bypass_selected" | "vpn_only_selected";

export type AmneziaNoiseSettings = {
  enabled: boolean;
  count: number;
  minSize: number;
  maxSize: number;
};

export type DNSPrivacySettings = {
  credentialRequired?: boolean;
  mode: DNSPrivacyMode;
  dohUrl: string;
  dotEndpoint: string;
};

export type SplitTunnelSettings = {
  mode: SplitTunnelMode;
  processes: string[];
};

export type KillSwitchSettings = {
  enabled: boolean;
};

// The dashboard's node choice. An empty node means Automatic, and empty types
// means every protocol.
export type ConnectionSelection = {
  node: string;
  types: string[];
  delaySort: boolean;
};

// What the app knows about newer releases.
//
// error is a string rather than a thrown failure: not reaching GitHub is
// ordinary where this app is used and is not worth interrupting anyone over.
// available stays false in that case, so a failed check never nags.
export type UpdateStatus = {
  // The running version, or "dev" for a build that did not come from a
  // release — which is never offered an update.
  current: string;
  latest: string;
  available: boolean;
  url: string;
  notes: string;
  checkedAt: string;
  error: string;
};

// One node of the catalogue. `name` is its identity — what the engine selects
// by — and `label` is the same name with the flag and channel marker removed.
export type WhiteVPNNode = {
  shareAvailable?: boolean;
  credentialRequired?: boolean;
  name: string;
  label: string;
  type: string;
  countryCode: string;
  server: string;
  port: number;
  transport: string;
  tls: boolean;
  // The share link this node arrived as, which is what sharing hands back.
  link: string;
  // The user took this node out of the subscription. It stays in the list so it
  // can be put back, is filtered from view unless hidden nodes are shown, and
  // never reaches the engine's configuration.
  hidden: boolean;
  // The stored config this node was made from, set only for configs added by
  // hand. A node from the catalogue or a subscription has none — it is a
  // reading of what the provider is serving and comes back unchanged at the
  // next refresh — which is how this page knows not to offer edit or delete
  // for it.
  profileId: string;
  // Measurements, each in one of three states rather than two: never run, run
  // and failed, run and measured. A node that could not be reached must not
  // look like one nobody has tested.
  // Each carries why it failed as well as that it did: "failed" on its own
  // tells someone to avoid a node without telling them why.
  reachTested: boolean;
  reachOk: boolean;
  reachMs: number;
  reachError: string;
  delayTested: boolean;
  delayOk: boolean;
  delayMs: number;
  delayError: string;
  speedTested: boolean;
  speedOk: boolean;
  speedBytesPerSecond: number;
  speedError: string;
};

// One run of the node tests: which nodes, which tests, and the numbers the user
// is allowed to change. Bounds live in internal/model; anything outside them is
// replaced with the default rather than clamped.
// One node's result and the list it belongs to. Node names come from providers,
// so two subscriptions can both hold a "Germany 01" — a result matched on the
// name alone would land on whichever list happens to be on screen.
export interface NodeMeasurement {
  subscriptionId: string;
  node: WhiteVPNNode;
}

export type NodeTestRequest = {
  // Which subscription the names belong to; empty means the selected one.
  subscriptionId?: string;
  nodes: string[];
  // Test every subscription in turn rather than one. `nodes` is ignored when it
  // is set — the names on one page do not describe the others.
  allSubscriptions?: boolean;
  reachability: boolean;
  delay: boolean;
  speed: boolean;
  reachabilityTimeoutMs: number;
  reachabilityWorkers: number;
  delayTimeoutMs: number;
  delayWorkers: number;
  delayUrl: string;
  speedBudgetMs: number;
  speedUrl: string;
};

// Mirrors model.ChainSettings: device → node 1 (entry) → node 2 (exit) →
// internet. Node 2 off is the ordinary single-hop connection.
export type ChainHopMode = "off" | "automatic" | "fixed";
export type ChainHop = { mode: ChainHopMode; subscriptionId?: string; node?: string };
export type ChainSettings = { entry: ChainHop; exit: ChainHop };
export type ChainSlot = "entry" | "exit";
export type ChainIssue = "same" | "shared" | "udp";

export type ChainOptionGroup = {
  subscriptionId: string;
  name: string;
  // Not a built-in catalogue: WARP, an added provider, saved configs.
  userMade: boolean;
  nodes: WhiteVPNNode[];
  // By node name: why it cannot fill this slot next to the other fixed node.
  issues?: Record<string, ChainIssue>;
};

export type ChainOptions = { groups: ChainOptionGroup[]; incomplete: boolean };

export type WhiteVPNNodeList = {
  nodes: WhiteVPNNode[];
  updatedAt: string;
};

// Mirrors model.WhiteVPNSettings. Every field here is a setting WhiteVPN for
// Android exposes, so that someone moving from the phone finds the same options.
// Destinations that never enter the tunnel — the user's own two lists.
//
// Not a country switch: mihomo's GEOIP rule downloads a database when one is
// not on disk and fails the whole configuration when it cannot reach it, so on
// a filtered network it would stop the tunnel rather than route around it.
export type DirectRoutingSettings = {
  enabled: boolean;
  // Matched by suffix: "ir" catches every .ir address.
  domains: string[];
  // CIDR ranges; a bare address is read as a single host.
  ips: string[];
};

export type WhiteVPNSettings = {
  publicOnly?: boolean;
  countryCode: string;
  connection: ConnectionSelection;
  splitTunnel: SplitTunnelSettings;
  directRouting: DirectRoutingSettings;
  tlsIntegrityEnabled: boolean;
  autoEch: boolean;
  smartAdaptive: boolean;
  fragments: FragmentSettings;
  amneziaNoise: AmneziaNoiseSettings;
  frontingIps: string[];
  dnsPrivacy: DNSPrivacySettings;
  killSwitch: KillSwitchSettings;
  language: string;
  // Saved through saveConnectionChain only; a settings save keeps the stored one.
  chain: ChainSettings;
  tunEnabled: boolean;
  setSystemProxy: boolean;
  allowLan: boolean;
  listenPort: number;
  acceptedPrivacyPolicyVersion: number;
};

export type FragmentSettings = {
  enabled: boolean;
  rawJson: string;
  alpn: string;
  cipherSuites: string;
};

export interface FilterNetRegion {
  id: string;
  labelEn: string;
  labelFa: string;
}

export interface FilterNetProgress {
  phase: string;
  completed: number;
  total: number;
  message: string;
  running: boolean;
}

export interface FilterNetParsedSummary {
  version: string;
  region: string;
  score: number;
  severity: "EXTREME" | "HIGH" | "MODERATE" | "LOW" | string;
  verdict: string;
  evasion: string;
  headlineEn: string;
  headlineFa: string;
  findingsEn: string[];
  findingsFa: string[];
  flags: string[];
  isClean: boolean;
  sniReset: boolean;
  inlineHttp302: boolean;
  antiFragTrap: boolean;
  caseSensitiveSni: boolean;
  httpsRrStripped: boolean;
  quicBlocked: boolean;
  dotBlocked: boolean;
  domainDohBlocked: boolean;
  bareIpDohWorks: boolean;
  dnsPoisoned: boolean;
  altPortsBlocked: boolean;
  allEncryptedDnsBlocked: boolean;
  cloudflareReachable: boolean;
  cloudflareHttpCode: number;
  fastlyStalledCount: number;
  cloudBlockedCount: number;
  cloudTotalCount: number;
  workingDoh: string[];
  workingDot: string[];
  workingEvasions: string[];
  blockedEvasions: string[];
  recommendedDns: string;
  recommendedFragment: string;
  speedDomesticMbps: number;
  speedForeignMbps: number;
  speedRatio: number;
  hasSpeed: boolean;
  durationMs: number;
  scannedAt: string;
  isPartial: boolean;
  cached: boolean;
  networkFingerprint: string;
  vpnActiveWarning: boolean;
}

export interface FilterNetRecommendation {
  enableFragment: boolean;
  fragmentMicroSplit: boolean;
  disableAutoEch: boolean;
  dnsMode: DNSPrivacyMode;
  dohUrl: string;
  dotEndpoint: string;
  deprioritizeUdp: boolean;
  preferPort443: boolean;
  suggestEmergencyEngine: boolean;
  reasonsEn: string[];
  reasonsFa: string[];
}

export interface FilterNetState {
  status: "idle" | "running" | "completed" | "cancelled" | "failed";
  region: string;
  mode: string;
  progress: FilterNetProgress;
  summary?: FilterNetParsedSummary;
  recommendation?: FilterNetRecommendation;
  error?: string;
  canExportHtml: boolean;
  vpnActiveWarning: boolean;
}
