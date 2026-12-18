# Ops Defender: DDoS considerations and limits

> **Experimental project:** Ops Defender is not a DDoS mitigation service.
> It does not absorb network or bandwidth floods, and no performance,
> capacity, or DDoS-effectiveness benchmark is currently published.

## Executive Summary

Ops Defender can detect selected request patterns and repeated activity from an
IP, then return a blocking decision for a trusted proxy to enforce. This is
not evidence that it can maintain availability during a denial-of-service
event. Use upstream network/DDoS mitigation and capacity controls; do not rely
on Ops Defender as the primary or sole mitigation.

The service analyzes HTTP request metadata. It cannot absorb volumetric or
network-layer attacks, and distributed traffic may evade per-IP decisions.
Effectiveness and resource use under attack have not been independently
measured.

---

## How Ops Defender Defends Against DDoS Attacks

### 1. **Rapid-request detection (not a general rate limiter)**

Ops Defender includes rate-limiting logic that automatically blocks IPs exhibiting suspicious request patterns:

**Mechanism:**
```go
// From defender.go (lines 213-226)
// Check for high request rate in short time
if !suspicious && len(tracker.RequestLogs) >= d.analysisThreshold {
    firstReq := tracker.RequestLogs[0].Timestamp
    lastReq := tracker.RequestLogs[len(tracker.RequestLogs)-1].Timestamp
    duration := lastReq.Sub(firstReq)
    
    // If threshold requests in less than 10 seconds, suspicious
    if duration < 10*time.Second {
        suspicious = true
        reason = "High request rate"
        // IP gets blocked for configured duration (default: 60 minutes)
    }
}
```

The default analysis threshold is five requests. Repeated requests within the
implementation's time window can be classified as suspicious and may result in
an IP block. This is a per-IP heuristic, not a configurable global rate
limiter or a guarantee against HTTP floods. The default block duration is 60
minutes; see [configuration](docs/configuration.md).

No DDoS effectiveness or throughput claim is made. Distributed attacks,
spoofed or untrusted proxy metadata, and high request volume can exceed the
service's capacity or bypass per-IP heuristics.

---

### 2. **Deferred Analysis Pattern**

Deferred analysis moves selected pattern evaluation off the request path, but
every protected request still passes through the proxy and `/check`. This does
not guarantee zero latency impact or that legitimate traffic is unaffected.

**How It Works:**
1. Requests for deferred rules may be allowed while observations accumulate
2. Requests are **logged asynchronously** to memory
3. Background worker **analyzes patterns offline**
4. If configured analysis classifies the activity as suspicious, the IP can be
   blocked
5. Subsequent requests from a blocked IP receive HTTP `403` in enforcement
   mode; simulation mode allows requests

This behavior describes implementation flow, not a measured latency, memory,
throughput, or DDoS result. See the [performance measurement guide](docs/performance.md).

---

### 3. **Multi-Pattern Attack Detection**

While primarily designed for security exploits, these patterns also help identify malicious DDoS bots:

**Detected Attack Patterns:**
- Path traversal attempts (`../`)
- SQL injection (`UNION SELECT`, `DROP TABLE`)
- XSS attempts (`<script`)
- WordPress exploit attempts (`/wp-admin`, `/wp-login`)
- Sensitive file access (`.env`, `.git`)
- Open redirect attempts
- Code injection (`eval(`)

**DDoS Relevance:**
- Many DDoS bots also probe for vulnerabilities
- Automated tools often leave identifiable fingerprints
- Early blocking of reconnaissance prevents later DDoS participation

---

### 4. **Persistent Blocking with Redis**

Optional Redis integration provides **stateful DDoS defense**:

**Features:**
- ✅ Blocked IPs persist across service restarts
- ✅ Automatic expiration after block duration (TTL)
- ✅ Historical block events stored for 7 days
- ✅ **Shared state across multiple defender instances** (critical for DDoS defense)
- ✅ Distributed caching for high-availability deployments

**DDoS Mitigation Value:**
```
IP Blocked → Add to blockedCache (memory) → Store in Redis (TTL=24h)
                ↓
    Next request hits cache (no Redis call)
                ↓
    After 24h: Redis expires, cache cleaned up
```

This enables:
- **Coordinated blocking** across multiple servers
- **Persistent memory** of attacking IPs
- **Long-term blocking** without memory bloat

---

## What Types of DDoS Does Ops Defender Protect Against?

### ✅ **Effective Against:**

#### 1. **HTTP Flood Attacks (Layer 7)**
- **Description:** Overwhelming the server with HTTP GET/POST requests
- **Ops Defense:** Rate limiting detects rapid requests and blocks the source IP
- **Limitation:** Only effective against concentrated sources; distributed floods bypass this

#### 2. **Slowloris Attacks (Layer 7)**
- **Description:** Slow HTTP requests that tie up server connections
- **Ops Defense:** Rate pattern analysis can detect unusual connection patterns
- **Limitation:** Depends on Nginx configuration; Ops helps but not primary defense

#### 3. **Application-Layer Attacks**
- **Description:** Attacks targeting specific application endpoints
- **Ops Defense:** Pattern matching identifies attack payloads early
- **Effectiveness:** High - blocks before reaching application

#### 4. **Bot-Driven DDoS**
- **Description:** Automated tools scanning and flooding
- **Ops Defense:** Detects automated patterns (rapid requests, exploit probes)
- **Effectiveness:** Good for scripted bots; limited against sophisticated botnets

---

### ❌ **Not Effective Against:**

#### 1. **Volumetric Attacks (Layer 3/4)**
- **Description:** Massive bandwidth consumption (100+ Gbps)
- **Why Ops Fails:** Operates at HTTP layer; traffic reaches server before analysis
- **Proper Defense:** Requires upstream DDoS scrubbing services (Cloudflare, AWS Shield)

#### 2. **Distributed HTTP Floods**
- **Description:** Millions of requests from thousands of unique IPs
- **Why Ops Fails:** Each IP stays below threshold (5 requests); can't distinguish from legitimate traffic
- **Limitation:** Rate limiting per IP ineffective when distributed across many IPs

#### 3. **Amplification Attacks**
- **Description:** DNS/NTP amplification flooding network layer
- **Why Ops Fails:** Never reaches application layer
- **Proper Defense:** Network-level filtering (firewall, ISP)

#### 4. **Protocol Attacks (SYN Flood, UDP Flood)**
- **Description:** Exploiting TCP/UDP protocol weaknesses
- **Why Ops Fails:** Operates at HTTP layer, not network layer
- **Proper Defense:** Network firewall, TCP SYN cookies, rate limiting at edge

---

## Comparison: Ops Defender vs. Dedicated DDoS Solutions

| Feature | Ops Defender | Cloudflare | AWS Shield | Nginx Rate Limiting |
|---------|---------------|------------|------------|---------------------|
| **Layer 7 HTTP Floods** | ✅ Partial | ✅ Full | ✅ Full | ✅ Good |
| **Layer 3/4 Network Floods** | ❌ No | ✅ Yes | ✅ Yes | ❌ No |
| **Volumetric Attacks** | ❌ No | ✅ Yes (multi-Tbps) | ✅ Yes | ❌ No |
| **Distributed Attacks** | ⚠️ Limited | ✅ Yes | ✅ Yes | ⚠️ Limited |
| **Geographic Filtering** | ❌ No | ✅ Yes | ✅ Yes | ❌ No |
| **Challenge/CAPTCHA** | ❌ No | ✅ Yes | ⚠️ Limited | ❌ No |
| **Attack Pattern Detection** | ✅ Yes | ✅ Advanced | ✅ ML-based | ⚠️ Basic |
| **Zero-Day Exploit Blocking** | ✅ Yes | ✅ Yes | ⚠️ Limited | ❌ No |
| **Cost** | Free (OSS) | $$$ | $$$$ | Free (included) |
| **Deployment** | Self-hosted | Cloud/CDN | Cloud | Self-hosted |

---

## Understanding the Nginx Integration

### Ops Defender Runs Through Nginx

**Important:** Ops Defender is not a standalone proxy - it integrates with Nginx using the `auth_request` directive. Nginx is the "engine" that routes all traffic through Ops Defender for validation.

**How the Integration Works:**

```nginx
server {
    listen 80;
    server_name example.com;

    # Every request triggers Ops Defender check
    auth_request /auth;
    
    location = /auth {
        internal;  # This endpoint is not publicly accessible
        proxy_pass http://localhost:8080/check;  # Ops Defender service
        proxy_set_header X-Original-URI $request_uri;
        proxy_set_header X-Real-IP $remote_addr;
    }

    location / {
        # If Ops Defender returns 200: request proceeds
        # If Ops Defender returns 404: request is blocked
        proxy_pass http://backend;
    }
}
```

**Request Flow:**
1. Client sends request to Nginx
2. Nginx intercepts via `auth_request /auth`
3. Nginx calls Ops Defender `/check` endpoint
4. Ops Defender analyzes and returns 200 (allow) or 404 (block)
5. If allowed, Nginx forwards to backend application
6. If blocked, Nginx returns 404 to client

### Why Add Nginx Rate Limiting?

Since Nginx is already handling all traffic, adding Nginx's built-in `limit_req` module provides **immediate first-line defense** before Ops Defender even analyzes the request.

**The Problem Without Nginx Rate Limiting:**

Ops Defender requires collecting `ANALYSIS_THRESHOLD` requests (default: 5) before it can analyze patterns and potentially block an IP. This means:
- First 5 requests from any IP always reach your backend (needed for analysis)
- During a DDoS, thousands of new IPs can each send 4 requests and never trigger analysis
- Even after analysis, blocking only occurs if suspicious patterns are detected
- Your backend still processes all these requests, consuming resources

**The Solution With Nginx Rate Limiting:**

```nginx
http {
    # Define rate limiting zones (10MB can track ~160,000 IPs)
    limit_req_zone $binary_remote_addr zone=general:10m rate=10r/s;
    
    server {
        location / {
            # Nginx blocks immediately if IP exceeds 10 req/s
            limit_req zone=general burst=20 nodelay;
            
            # Ops Defender analyzes patterns
            auth_request /auth;
            
            proxy_pass http://backend;
        }
    }
}
```

**How This Creates Layered Defense:**

| Layer | What It Does | When It Acts | DDoS Protection |
|-------|--------------|--------------|-----------------|
| **Nginx Rate Limiting** | Enforces max requests/second per IP | **Immediately** (request 1+) | Stops volumetric floods instantly |
| **Ops Defender** | Analyzes patterns, blocks malicious behavior | After threshold (request 5+) | Stops sophisticated attacks with patterns |

**Example Attack Scenario:**

```
Attack: 1000 IPs sending 100 requests/second each

Without Nginx rate limiting:
├─ All 100,000 req/s hit Ops Defender
├─ First 5 requests from each IP allowed (5,000 requests)
├─ Backend overwhelmed processing requests
└─ Server may crash before Ops Defender can analyze patterns

With Nginx rate limiting (10 req/s limit):
├─ Nginx immediately blocks 90% of requests (90,000 req/s dropped)
├─ Only 10,000 req/s reach Ops Defender (10 req/s per IP)
├─ Ops Defender analyzes patterns in these 10 req/s per IP
├─ Detects attack patterns and blocks malicious IPs
├─ Backend only processes legitimate traffic
└─ Server remains stable
```

### Recommended Combined Configuration

**For Production DDoS Protection:**

```nginx
http {
    # Global rate limiting zones
    limit_req_zone $binary_remote_addr zone=general:10m rate=10r/s;
    limit_req_zone $binary_remote_addr zone=api:10m rate=5r/s;
    limit_req_zone $binary_remote_addr zone=strict:10m rate=1r/s;
    
    # Connection limits (simultaneous connections per IP)
    limit_conn_zone $binary_remote_addr zone=conn_limit:10m;
    
    server {
        listen 80;
        server_name example.com;
        
        # Global connection limit: max 10 simultaneous connections per IP
        limit_conn conn_limit 10;
        
        # Ops Defender check for all locations
        auth_request /auth;
        
        location = /auth {
            internal;
            proxy_pass http://localhost:8080/check;
            proxy_pass_request_body off;       # Don't send request body to auth service
            proxy_set_header Content-Length "";  # Optimization: auth doesn't need body
            proxy_set_header X-Original-URI $request_uri;
            proxy_set_header X-Real-IP $remote_addr;
        }
        
        # Public pages - moderate limits
        location / {
            limit_req zone=general burst=20 nodelay;
            proxy_pass http://backend;
        }
        
        # API endpoints - stricter limits
        location /api/ {
            limit_req zone=api burst=10 nodelay;
            proxy_pass http://backend;
        }
        
        # Login/signup - very strict limits
        location ~ ^/(login|signup|register) {
            limit_req zone=strict burst=3 nodelay;
            proxy_pass http://backend;
        }
    }
}
```

**Parameter Explanation:**

- `rate=10r/s` - Average rate limit (10 requests per second)
- `burst=20` - Allow temporary bursts up to 20 requests
- `nodelay` - Don't queue excess requests, reject immediately
- `zone=general:10m` - Memory allocation (10MB) for tracking IPs

**Tuning Recommendations:**

| Traffic Pattern | rate= | burst= | Use Case |
|----------------|-------|--------|----------|
| Static content | 20r/s | 50 | High-traffic public pages |
| Dynamic content | 10r/s | 20 | Standard web applications |
| API endpoints | 5r/s | 10 | REST APIs, AJAX calls |
| Authentication | 1r/s | 3 | Login, signup, password reset |
| Admin panels | 1r/s | 2 | Admin-only areas |

### Benefits of the Combined Approach

**Nginx Rate Limiting:**
- ✅ **Instant protection** - No analysis required
- ✅ **Stops volumetric floods** - Enforces hard limits
- ✅ **Minimal overhead** - Negligible latency impact
- ✅ **Per-endpoint control** - Different limits for different paths
- ⚠️ **Simple logic only** - Cannot detect attack patterns

**Ops Defender:**
- ✅ **Pattern detection** - Identifies SQL injection, XSS, etc.
- ✅ **Adaptive blocking** - Learns from request patterns
- ✅ **Long-term blocking** - Remembers malicious IPs for hours/days
- ✅ **Detailed reporting** - Attack forensics and statistics
- ⚠️ **Requires threshold** - First N requests always allowed

**Together:**
- ✅ **Comprehensive protection** - Immediate + intelligent blocking
- ✅ **Resource efficiency** - Nginx stops floods, Ops analyzes threats
- ✅ **Zero blind spots** - Volumetric AND pattern-based attacks covered
- ✅ **Better performance** - Backend only processes legitimate traffic

---

## Best Practices: Using Ops Defender for DDoS Protection

### 1. **Layer It with Other Defenses**

Ops Defender should be **one layer** in a defense-in-depth strategy:

```
Internet Traffic
    ↓
[1] CDN/DDoS Scrubbing Service (Cloudflare, AWS Shield)
    ↓ (Clean traffic)
[2] Network Firewall (iptables, AWS Security Groups)
    ↓ (Allowed protocols)
[3] Nginx Rate Limiting (connections/second)
    ↓ (Rate-limited)
[4] Ops Defender (pattern analysis + adaptive blocking)
    ↓ (Validated traffic)
[5] Your Application
```

### 2. **Tune Configuration for DDoS Scenarios**

Adjust these environment variables for better DDoS protection:

```bash
# More aggressive blocking (3 requests instead of 5)
ANALYSIS_THRESHOLD=3

# Longer block duration (24 hours instead of 1 hour)
BLOCK_DURATION=1440

# Use Redis for distributed blocking
REDIS_URL=redis://your-redis:6379/0
```

### 3. **Enable Monitoring and Alerting**

Monitor these indicators for DDoS attacks:

```bash
# Check current stats
curl http://localhost:8080/stats

# Generate hourly reports during suspected attack
curl http://localhost:8080/report?period=1

# Enable email alerts
EMAIL_ENABLED=true \
EMAIL_TO=ops@example.com \
SMTP_HOST=smtp.gmail.com \
SMTP_PORT=587 \
SMTP_USER=alerts@yourdomain.com \
SMTP_PASSWORD=your-app-password \
./ops-defender
```

### 4. **Deploy with High Availability**

For DDoS resilience, run multiple instances:

```yaml
# docker-compose.yml
version: '3.8'
services:
  ops-defender-1:
    image: ops-defender
    environment:
      - REDIS_URL=redis://redis:6379/0
    deploy:
      replicas: 3  # Multiple instances
  
  redis:
    image: redis:alpine
    command: redis-server --maxmemory 256mb --maxmemory-policy allkeys-lru
```

### 5. **Combine with Nginx Rate Limiting**

Since Ops Defender runs through Nginx, adding Nginx's built-in rate limiting provides immediate first-line defense. See the detailed explanation in the [Understanding the Nginx Integration](#understanding-the-nginx-integration) section earlier in this document for:

- Why Nginx rate limiting is critical alongside Ops Defender
- Complete production configuration examples
- Parameter tuning recommendations
- How the two layers complement each other

**Quick Reference:**
```nginx
limit_req_zone $binary_remote_addr zone=general:10m rate=10r/s;

location / {
    limit_req zone=general burst=20 nodelay;  # Nginx: immediate protection
    auth_request /auth;                        # Ops: pattern analysis
    proxy_pass http://backend;
}
```

---

## Performance Under DDoS Conditions

No reproducible end-to-end latency, throughput, memory, or stress-test results
are available. The previously listed cache timings, memory estimates, and
traffic-impact claims have been removed rather than presented as benchmarks.
See the [performance measurement guide](docs/performance.md) for a reproducible
measurement checklist.

---

## Recommendations

### For any application

Do not treat Ops Defender as sufficient DDoS protection at any scale.
Evaluate it as an additional request-analysis layer in a staging environment.
Use upstream mitigation and application-level capacity controls.

### For High-Traffic or Mission-Critical Applications

**Ops Defender should be COMBINED with:**
- **CDN/DDoS Scrubbing**: Cloudflare, AWS CloudFront, Akamai
- **Web Application Firewall (WAF)**: AWS WAF, Cloudflare WAF
- **Network-Level Protection**: AWS Shield, Azure DDoS Protection
- **Geographic Filtering**: Cloudflare Access Rules
- **CAPTCHA Challenges**: Cloudflare Turnstile, hCaptcha

**Architecture:**
```
Cloudflare (DDoS Scrubbing + WAF)
    ↓
AWS Shield (Network-layer protection)
    ↓
Load Balancer
    ↓
Multiple Ops Defender Instances (via Redis)
    ↓
Nginx (Rate limiting + SSL termination)
    ↓
Application Servers
```

### For Enterprise Applications

Ops Defender is not a primary DDoS defense. Use:
- Dedicated DDoS mitigation services
- Multi-region deployments
- Anycast networking
- Advanced bot management
- Real-time threat intelligence

**Potential role after independent evaluation:**
- Additional request-pattern analysis behind a trusted proxy.
- An operational signal through reports and monitoring endpoints.
- A complement to, not a replacement for, upstream mitigation and application
  security controls.

---

## Limitations and Known Weaknesses

### 1. **Per-IP Rate Limiting Only**
- **Issue**: Distributed attacks from many IPs bypass threshold
- **Impact**: 10,000 IPs × 4 requests each = 40,000 total requests (all allowed)
- **Mitigation**: Combine with global rate limiting (Nginx `limit_req`)

### 2. **No CAPTCHA or Challenge Support**
- **Issue**: Cannot distinguish humans from bots under attack
- **Impact**: Legitimate users may be blocked if they trigger rate limits
- **Mitigation**: Use Cloudflare or similar service for bot challenges

### 3. **First N Requests Always Allowed**
- **Issue**: Analysis threshold (default 5) means first 5 requests always pass
- **Impact**: One-time attack payloads (single exploit attempt) get through
- **Mitigation**: Lower `ANALYSIS_THRESHOLD` to 3, but increases false positives

### 4. **No Geographic Blocking**
- **Issue**: Cannot block entire countries/regions
- **Impact**: Country-specific DDoS campaigns cannot be geofenced
- **Mitigation**: Use Cloudflare Access Rules or AWS WAF geo-blocking

### 5. **Memory-Based Tracking Limits**
- **Issue**: Extremely large attacks (100k+ unique IPs) could attempt memory exhaustion
- **Impact**: Without limits, memory consumption grows unbounded
- **Mitigation**: `MAX_TRACKED_IPS` enforces hard limit with LRU eviction

---

## Memory Exhaustion Attacks: Analysis and Mitigation

### The Risk: Can Tracking Consume Memory?

Tracking requests uses memory. `MAX_TRACKED_IPS` limits the active tracker
count, but it is not a byte-level cap on total process memory. Blocked-IP
state, request history, runtime overhead, and workload affect actual use.
There is no reproducible per-IP memory estimate; measure the service under a
representative load.

### Attack Scenario

**Without an effective count limit:**
```
Attacker controls botnet with 100,000 unique IPs
Each IP sends 1 request
Each unique IP may add tracker state
Actual memory depends on runtime and retained request history
```

**The Attack Vector:**
1. Attacker floods system with requests from many unique IPs
2. Each new IP requires memory allocation for tracking
3. Resource use can grow under high IP diversity
4. The impact depends on configuration and available resources

### Ops Defender's Protection Mechanisms

#### 1. **Tracked-IP count limit (`MAX_TRACKED_IPS`)**

**Default:** 10,000 tracked IPs simultaneously  
This is a count limit, not a byte limit or a total-process memory cap.

```bash
# Example count settings; validate resource use for your workload
MAX_TRACKED_IPS=10000 ./ops-defender
MAX_TRACKED_IPS=50000 ./ops-defender
```

**How It Works:**
- Tracks number of active IPs in memory
- When limit reached, triggers LRU eviction
- Prevents unbounded memory growth
- Configurable based on deployment size

#### 2. **Preemptive Bulk LRU (Least Recently Used) Eviction**

Ops Defender uses **preemptive eviction** at 93% capacity to avoid hitting hard limits:

**Trigger Points:**
- **Preemptive**: Eviction starts at 93% of `MAX_TRACKED_IPS` (optimized threshold)
- **Hard Limit**: Fallback at 100% if preemptive didn't complete

**Configured threshold:**
The current implementation starts eviction at 93% of the tracked-IP limit and
uses a default 10% batch. These are implementation settings, not measured
guarantees about memory use, burst capacity, or eviction latency.

**Process:**
1. At 93% capacity, system identifies the oldest 10% of IPs by last request timestamp
2. Evicts that batch of IPs from tracking (frees memory)
3. Sets `evictionInProgress` flag to prevent concurrent evictions (race condition protection)
4. Allocates memory for new IPs immediately
5. Clears flag after completion
6. Logs bulk eviction event with before/after counts

**Code Implementation:**
```go
// Preemptive eviction at 93% capacity (optimized)
evictionThreshold := int(float64(maxTrackedIPs) * 0.93)

if currentCount >= evictionThreshold && !evictionInProgress {
    evictionInProgress = true
    go func() {
        d.evictBulkIPsSync()  // Bulk LRU eviction (10% at once)
        evictionInProgress = false
    }()
}
```

**Current eviction behavior:**
- **Proactive**: Starts before the configured tracker count is reached
- **Efficiency**: Evicts 10% at once instead of one IP at a time
- **Race-safe**: Flag prevents concurrent evictions from multiple requests
- **Non-blocking**: Async eviction doesn't block request processing
- **Configurable**: Set via `EVICTION_BATCH_PERCENT` environment variable

**Example Scenarios:**

| Max IPs | Threshold (93%) | Batch (10%) | When Eviction Triggers |
|---------|-----------------|-------------|------------------------|
| 10,000 | 9,300 IPs | 1,000 IPs | At 9,300 tracked IPs |
| 10,000 (20% batch) | 9,300 IPs | 2,000 IPs | At 9,300 tracked IPs |
| 50,000 | 46,500 IPs | 5,000 IPs | At 46,500 tracked IPs |
| 1,000 | 930 IPs | 100 IPs | At 930 tracked IPs |

**Race Condition Prevention:**
```
Request 1: Sees 9300 IPs → Sets flag → Triggers eviction
Request 2: Sees 9005 IPs → Checks flag → Skips (already evicting)
Request 3: Sees 9010 IPs → Checks flag → Skips (already evicting)
...eviction completes, removes 1000 IPs...
Request N: Sees 8015 IPs → Below threshold → No eviction needed
```

**Effect:**
- Active tracker entries are removed in batches as the configured count
  threshold is reached.
- This does not guarantee a bound on total process memory or prevent all
  resource-exhaustion scenarios.
- Validate eviction behavior under representative concurrent traffic.

#### 3. **Request Log Size Limits**

Each tracked IP has limited request history:
- **Maximum:** 100 requests logged per IP
- **Automatic truncation:** Older requests dropped
- **Memory footprint:** Depends on runtime and workload; no per-IP estimate is
  published.

```go
// Cleanup old request logs (keep only last 100)
if len(tracker.RequestLogs) > 100 {
    tracker.RequestLogs = tracker.RequestLogs[len(tracker.RequestLogs)-100:]
}
```

#### 4. **Automatic Cleanup of Inactive IPs**

Background worker runs every 5 minutes:
- Removes IPs inactive for >1 hour
- Cleans expired blocked IPs from cache
- Frees memory proactively

```go
// Remove IPs from memory after 1 hour of inactivity
if time.Since(lastReq) > 1*time.Hour {
    delete(d.ipTrackers, ip)
}
```

#### 5. **Memory Usage Monitoring**

Real-time monitoring via `/stats` endpoint:
```bash
curl http://localhost:8080/stats | jq '.memory_usage'
```

**Response:**
```json
{
  "tracked_ips": 9845,
  "max_tracked_ips": 10000,
  "dropped_ips": 1523,
  "usage_percent": 98.45
}
```

**Alerts:**
- `usage_percent > 90%`: High memory pressure, consider increasing limit
- `dropped_ips` increasing: Active memory exhaustion attempt
- Monitor `dropped_ips` rate for attack detection

### Attack Scenarios and Outcomes

#### Scenario 1: Massive IP Diversity Attack

**Attack:** 100,000 unique IPs, each sending 1 request

**Without Protection:**
- High IP diversity increases tracker allocations.
- Actual memory impact has not been measured.

**With Protection (`MAX_TRACKED_IPS=10000`):**
- The configured limit bounds the active tracker count, not total process
  memory. The service may drop or evict tracking state at capacity.
- This does not guarantee availability under attack.

#### Scenario 2: Sustained Distributed Attack

**Attack:** 50,000 IPs, continuous requests for 1 hour

**Without Protection:**
- All IPs tracked indefinitely
- Resource use depends on tracker state and runtime.

**With Protection (`MAX_TRACKED_IPS=10000`, `EVICTION_BATCH_PERCENT=0.10`):**
- When limit reached, evicts 1,000 IPs at once (10% bulk eviction)
- Eviction does not guarantee which source IPs remain tracked or will be
  blocked.

#### Scenario 3: Low-Rate Distributed Attack

**Attack:** 1 million IPs, 1 request per IP over 24 hours

**Without Protection:**
- Peak memory: 1M IPs tracked simultaneously
- Actual resource impact depends on workload and runtime.

**With Protection:**
- Inactive IPs cleaned up after 1 hour
- Bulk eviction removes 10% when limit reached
- Peak tracked: ~10,000 IPs (limit)
- This tracker-count behavior is not a total-memory or availability guarantee.

### Example tracker-count settings (not sizing guidance)

The following values show how to configure tracker counts. They are not
recommendations for user counts, memory sizing, or production capacity.

```bash
MAX_TRACKED_IPS=10000
EVICTION_BATCH_PERCENT=0.10
ANALYSIS_THRESHOLD=5
BLOCK_DURATION=1440
```

### Tuning Eviction Batch Percentage

The `EVICTION_BATCH_PERCENT` controls how aggressively IPs are evicted:

| Batch % | Use Case | Trade-offs |
|---------|----------|------------|
| 0.05 (5%) | Low IP turnover, stable traffic | More frequent evictions, lower overhead per eviction |
| 0.10 (10%) | **Default - balanced** | Good for most deployments |
| 0.20 (20%) | High IP diversity attacks | Fewer evictions, higher overhead per eviction |
| 0.30 (30%) | Extremely high turnover | Very aggressive, may evict too many IPs |

**Recommendation:** Start with 10% (default) and adjust based on monitoring:
- If `dropped_ips` increasing rapidly: Consider increasing batch percentage (e.g., 0.15-0.20)
- If memory consistently near limit: Consider decreasing batch percentage (e.g., 0.05) or increasing `MAX_TRACKED_IPS`

### Combining with Other Defenses

For comprehensive protection against memory exhaustion:

**Layer 1: Network-Level Rate Limiting (Nginx)**
```nginx
limit_req_zone $binary_remote_addr zone=general:10m rate=10r/s;
limit_conn_zone $binary_remote_addr zone=conn_limit:10m;

location / {
    limit_req zone=general burst=20 nodelay;
    limit_conn conn_limit 10;  # Max 10 connections per IP
    auth_request /auth;         # Ops Defender
}
```

**Benefits:**
- Nginx limits connections per IP (prevents socket exhaustion)
- Rate limits reduce request flood volume
- Ops Defender analyzes patterns within allowed rate

**Layer 2: Ops Defender Memory Limits**
- Caps tracked IPs at `MAX_TRACKED_IPS`
- LRU eviction prevents unbounded growth
- Monitors memory pressure

**Layer 3: Redis for Distributed State**
- Blocked IPs persist across restarts
- Shared blocking across multiple instances
- Reduces per-instance memory pressure

### Monitoring and Alerting

**Key Metrics to Monitor:**

1. **Memory Usage Percentage**
   ```bash
   watch -n 5 'curl -s localhost:8080/stats | jq .memory_usage.usage_percent'
   ```
   - Alert: >80% sustained
   - Action: Increase `MAX_TRACKED_IPS` or add more instances

2. **Dropped IPs Rate**
   ```bash
   # Check growth of dropped_ips over time
   curl -s localhost:8080/stats | jq .memory_usage.dropped_ips
   ```
   - Alert: Rapidly increasing (>100/minute)
   - Action: Possible memory exhaustion attack in progress

3. **Tracked IPs Trend**
   ```bash
   curl -s localhost:8080/stats | jq .memory_usage.tracked_ips
   ```
   - Alert: Consistently at max limit
   - Action: Review attack patterns, consider increasing limit

### Conclusion: Is Memory Logging Harmful?

**Answer:** Memory logging carries inherent risk, but Ops Defender's multi-layer protection makes it **safe for production use** when properly configured:

**✅ Protected Against:**
- Unbounded memory growth
- Memory exhaustion attacks
- Single-instance memory pressure

**⚠️ Considerations:**
- Configure `MAX_TRACKED_IPS` based on expected traffic
- Monitor memory metrics regularly
- Use Redis for distributed deployments
- Combine with Nginx rate limiting

**❌ Not a Silver Bullet:**
- Won't stop network-layer DDoS
- Limited effectiveness against massive IP diversity
- Should be one layer in defense-in-depth strategy

**Best Practice:** Deploy Ops Defender with:
- `MAX_TRACKED_IPS` set appropriately for your traffic
- Redis for persistence and distributed state
- Nginx rate limiting for immediate protection
- Monitoring and alerting on memory metrics

---

## Testing DDoS Defense Capabilities

### Automated Testing

Use the included test suite:

```bash
# Test attack detection patterns
./test-attacks.sh

# Simulate realistic load with attacks
DURATION=60 RPS=20 ATTACK_RATIO=0.15 ./load-test.sh

# Monitor blocking effectiveness
watch -n 1 'curl -s http://localhost:8080/stats | jq'
```

### Manual DDoS Simulation

```bash
# 1. Start Ops Defender
./ops-defender

# 2. Simulate HTTP flood from single IP (should be blocked)
for i in {1..20}; do
  curl -H "X-Real-IP: 203.0.113.50" \
       -H "X-Original-URI: /api/data" \
       http://localhost:8080/check
done

# 3. Check if IP was blocked
curl http://localhost:8080/stats | jq '.top_ips[] | select(.ip == "203.0.113.50")'

# 4. Verify subsequent requests blocked
curl -H "X-Real-IP: 203.0.113.50" \
     -H "X-Original-URI: /any/path" \
     http://localhost:8080/check
# Should return 404
```

### Distributed Attack Simulation

```bash
# Simulate distributed attack (many IPs, low rate each)
for ip in {1..100}; do
  for req in {1..4}; do
    curl -H "X-Real-IP: 10.0.${ip}.1" \
         -H "X-Original-URI: /api/data" \
         http://localhost:8080/check &
  done
done
wait

# Result: All requests allowed (below threshold per IP)
# This demonstrates Ops Defender's limitation against distributed DDoS
```

---

## Conclusion

### Summary

**Ops Defender provides meaningful DDoS protection for:**
- ✅ Application-layer HTTP floods from concentrated sources
- ✅ Bot-driven attacks with identifiable patterns
- ✅ Slow and low-rate DDoS attacks
- ✅ Protection against zero-day exploits (via pattern matching)

**Ops Defender does NOT protect against:**
- ❌ Massive volumetric attacks (Tbps-scale)
- ❌ Distributed attacks from millions of unique IPs
- ❌ Network-layer protocol attacks (SYN floods, UDP floods)
- ❌ Advanced DDoS with low per-IP request rates

### Final Recommendation

**Use Ops Defender as a complementary defense layer**, not as your primary DDoS protection. For comprehensive DDoS defense:

1. **Essential (All Applications):**
   - CDN with DDoS protection (Cloudflare, AWS CloudFront)
   - Ops Defender for application-layer intelligence
   - Nginx rate limiting for immediate protection

2. **Recommended (Medium to Large):**
   - WAF (Web Application Firewall)
   - Network-level DDoS protection (AWS Shield, Azure DDoS)
   - Multi-region deployment

3. **Enterprise:**
   - Dedicated DDoS mitigation service
   - Anycast networking
   - 24/7 Security Operations Center (SOC)

**Ops Defender's Unique Value:**
- Zero-cost, open-source defense layer
- Application-aware blocking (not just rate limiting)
- Detailed attack reporting and forensics
- Easy integration with existing Nginx deployments
- No vendor lock-in

---

## Additional Resources

### Related Documentation
- [Main README](README.md) - Full Ops Defender documentation
- [Nginx Configuration Example](nginx.conf.example) - Integration guide

### Testing Tools
- `test-attacks.sh` - Automated attack pattern validation
- `load-test.sh` - Load testing with mixed traffic

### External Resources
- [OWASP DDoS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)
- [Cloudflare DDoS Threat Report](https://www.cloudflare.com/ddos/)
- [Nginx Rate Limiting](https://www.nginx.com/blog/rate-limiting-nginx/)

### Support

For questions, bug reports, or feature requests:
- **GitHub Issues**: https://github.com/luisgizirian/ops-defender/issues
- Review existing issues before creating new ones
- Community members can learn from discussions and solutions
