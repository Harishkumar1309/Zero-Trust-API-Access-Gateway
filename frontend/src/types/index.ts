export interface Membership {
  tenantId: string;
  tenantName: string;
  tenantSlug: string;
  role: string;
}

export interface UserProfile {
  id: string;
  email: string;
  fullName: string;
  status: string;
  roles: string[];
  memberships: Membership[];
  createdAt: string;
}

export interface AuthResponse {
  accessToken: string;
  refreshToken: string;
  tokenType: string;
  expiresIn: number;
  user: UserProfile;
}

export interface Tenant {
  id: string;
  name: string;
  slug: string;
  status: string;
  memberCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface TenantMember {
  id: string;
  userId: string;
  email: string;
  fullName: string;
  role: string;
  createdAt: string;
}

export interface ApiClient {
  id: string;
  tenantId: string;
  tenantName: string;
  tenantSlug: string;
  clientName: string;
  clientIdentifier: string;
  description?: string;
  status: string;
  activeKeys: number;
  createdAt: string;
  updatedAt: string;
}

export interface ApiKeyMetadata {
  id: string;
  clientId: string;
  keyPrefix: string;
  label?: string;
  status: string;
  expiresAt?: string;
  lastUsedAt?: string;
  createdAt: string;
}

export interface GeneratedApiKeyResponse {
  metadata: ApiKeyMetadata;
  plainApiKey: string;
}

export interface PolicyDocument {
  conditions: {
    resource: string;
    methods: string[];
    roles: string[];
    clientIdentifiers: string[];
    requireTrustedDevice: boolean;
    timeWindow?: { startUtc: string; endUtc: string } | null;
    attributes: Record<string, string>;
  };
  rateLimit?: {
    requests: number;
    windowSeconds: number;
    burstCapacity?: number;
  } | null;
}

export interface Policy {
  id: string;
  tenantId: string;
  tenantName: string;
  tenantSlug: string;
  name: string;
  description?: string;
  priority: number;
  effect: 'ALLOW' | 'DENY';
  rules: PolicyDocument;
  version: number;
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface PolicyVersion {
  id: string;
  policyId: string;
  version: number;
  name: string;
  description?: string;
  priority: number;
  effect: 'ALLOW' | 'DENY';
  rules: PolicyDocument;
  enabled: boolean;
  createdBy?: string;
  createdAt: string;
}

export interface EvaluationStep {
  policyId: string;
  policyName: string;
  priority: number;
  effect: string;
  matched: boolean;
  detail: string;
}

export interface SimulationResult {
  decision: string;
  matchedPolicyId?: string;
  matchedPolicyName?: string;
  matchedPolicyVersion?: number;
  reason: string;
  rateLimit?: { requests: number; windowSeconds: number; burstCapacity?: number } | null;
  steps: EvaluationStep[];
}

export interface GatewayRoute {
  id: string;
  tenantId: string;
  tenantName: string;
  tenantSlug: string;
  routeName: string;
  pathPattern: string;
  targetUri: string;
  allowedMethods: string[];
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface RateLimitConfig {
  id: string;
  tenantId: string;
  tenantName: string;
  clientId?: string;
  clientName?: string;
  routeId?: string;
  routeName?: string;
  requestsPerWindow: number;
  windowSeconds: number;
  burstCapacity: number;
  enabled: boolean;
  createdAt: string;
}

export interface SecurityEvent {
  id: string;
  tenantId?: string;
  clientId?: string;
  correlationId: string;
  eventType: string;
  resource?: string;
  httpMethod?: string;
  decision: string;
  reason?: string;
  sourceIp?: string;
  metadata: Record<string, unknown>;
  createdAt: string;
}

export interface PageResponse<T> {
  content: T[];
  totalElements: number;
  totalPages: number;
  number: number;
  size: number;
}

export interface ThreatAlert {
  id: string;
  tenantId?: string;
  clientId?: string;
  correlationId?: string;
  sourceIp?: string;
  threatType: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  responseAction: string;
  reason: string;
  occurrenceCount: number;
  status: 'OPEN' | 'ACKNOWLEDGED' | 'RESOLVED' | 'FALSE_POSITIVE';
  createdAt: string;
  resolvedAt?: string;
}

export interface BlockedIp {
  id: string;
  tenantId?: string;
  ipAddress: string;
  reason: string;
  expiresAt?: string;
  createdAt: string;
}

export interface DashboardOverview {
  totalRequests: number;
  allowedRequests: number;
  deniedRequests: number;
  rateLimitedRequests: number;
  blockedRequests: number;
  activeClients: number;
  activeTenants: number;
  openThreats: number;
  blockedIpCount: number;
  activePolicies: number;
  activeRoutes: number;
  recentEvents: SecurityEvent[];
}

export interface TrafficPoint {
  time: string;
  timestamp: string;
  allowed: number;
  denied: number;
  rateLimited: number;
  blocked: number;
  total: number;
}

export interface SystemHealth {
  status: string;
  timestamp: string;
  database: string;
  redis: string;
  gatewaySnapshotSynced: boolean;
  uptimeSeconds: number;
  javaVersion: string;
  memory: { usedMb: number; totalMb: number; maxMb: number };
}
