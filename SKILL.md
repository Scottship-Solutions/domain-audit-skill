---
name: domain-audit
description: Use when performing a comprehensive external domain security assessment, auditing email authentication (SPF/DKIM/DMARC), web application security, DNS infrastructure, or TLS configuration. Also use when validating findings from a prior security scan, when a client has experienced a BEC or security incident, or when the user says "run an audit on [domain]".
---

# Domain Security Audit

Comprehensive external-only domain security assessment. Runs three parallel deep-dive assessments (email, web, DNS/infrastructure), then applies senior review to distinguish real risks from sloppy housekeeping.

---

## Execution Model

Ask the user for:
1. **Target domain** (e.g., `madmuseum.org`)
2. **Output destination** -- Google Doc (provide URL/ID) or local markdown file (provide path)
3. **Context** -- any known incidents, prior scans to validate, or specific concerns

Then launch **3 agents in parallel** (single message, 3 Agent tool calls). Each agent runs all tests via Bash and returns findings with severity ratings and attack scenarios.

After all 3 agents return, apply the **Senior Review** framework, compile the final report, and write to the output destination.

---

## Agent 1: Email Security Deep Dive

This is the highest-value assessment for any organization, especially post-BEC. Prompt the agent with:

### Tests to Run

**SPF Chain Resolution:**
```bash
dig +short TXT {domain} | grep spf
# Follow EVERY include recursively:
# dig +short TXT {each_include}
# Count DNS lookups precisely against RFC 7208 limit of 10
# Check ~all vs -all
```

**DMARC Policy Analysis:**
```bash
dig +short TXT _dmarc.{domain}
# Check: p=, sp=, rua=, ruf=, pct=, adkim=, aspf=
# Missing sp= means subdomains may inherit p=none in some interpretations
```

**DKIM Key Analysis -- check ALL common selectors:**
```bash
# M365
dig +short CNAME selector1._domainkey.{domain}
dig +short CNAME selector2._domainkey.{domain}
# SendGrid
dig +short CNAME s1._domainkey.{domain}
dig +short CNAME s2._domainkey.{domain}
# Mailchimp
dig +short CNAME k1._domainkey.{domain}
dig +short CNAME k2._domainkey.{domain}
# Google Workspace
dig +short TXT google._domainkey.{domain}
# Others: default, proofpoint, pp1, cm, mandrill, em, zoho, dkim, mail, smtp, mxvault, everlytickey1
# For each found key: determine RSA bit length (1024 vs 2048) from base64 length
```

**MX Records and Gateway Bypass:**
```bash
dig +short MX {domain}
# If using email gateway (Proofpoint, Mimecast, etc.):
# Check if M365/Google MX is also publicly accessible
# Resolve the fallback MX to IPs -- if reachable, gateway is bypassable
dig +short A {fallback_mx_hostname}
```

**Email Transport Security:**
```bash
dig +short TXT _mta-sts.{domain}
dig +short TXT _smtp._tls.{domain}
dig +short TLSA _25._tcp.{domain}
dig +short TXT default._bimi.{domain}
```

**Subdomain Email Spoofing:**
```bash
# Check if subdomains have their own SPF/DMARC
dig +short TXT _dmarc.{subdomain}.{domain}
dig +short TXT {subdomain}.{domain}
# Repeat for each known subdomain
```

**Lookalike Domains:**
```bash
# Check common typosquats and TLD variants
dig +short A {domain_without_last_letter}
dig +short A {domain_with_hyphen}
dig +short A {domain_typos}  # transposed letters, rn for m, etc.
dig +short A {domain}.net
dig +short A {domain}.org
dig +short A {domain}.com  # if .org is primary, etc.
```

**M365 Tenant Enumeration:**
```bash
curl -s "https://login.microsoftonline.com/{domain}/.well-known/openid-configuration" --connect-timeout 10 | grep tenant_id
# User enumeration (silent, no alerts):
curl -s -X POST "https://login.microsoftonline.com/common/GetCredentialType" \
  -H "Content-Type: application/json" \
  -d '{"Username":"test@{domain}"}' --connect-timeout 10
# IfExistsResult=0 means account EXISTS, 1 means does NOT exist
```

### What to Look For
- SPF at or near 10 DNS lookup limit
- Missing DKIM for primary mail platform
- DMARC at quarantine instead of reject, or missing reporting
- Email gateway bypassable via fallback MX
- No MTA-STS (email-in-transit interception risk)
- Unregistered lookalike domains (especially rn-for-m trick)
- M365 user enumeration exposing valid accounts

---

## Agent 2: Web Application Security

### Tests to Run

**Tech Stack Identification:**
```bash
curl -s -k -I https://{domain}/ --connect-timeout 10 --max-time 20
# Check: Server, X-Powered-By, X-Generator, Set-Cookie patterns
# Identify CMS, hosting, CDN/WAF
```

**Content Discovery (adapt paths to detected CMS):**
```bash
# WordPress paths:
/robots.txt /sitemap.xml /xmlrpc.php /wp-login.php /wp-admin/ /wp-json/
/wp-json/wp/v2/users /wp-content/ /wp-includes/ /readme.html /license.txt
/wp-cron.php /wp-trackback.php

# General paths:
/admin /administrator /login /.env /.git/config /.git/HEAD /.htaccess
/.htpasswd /phpinfo.php /server-status /server-info
/.well-known/security.txt /crossdomain.xml /.svn/entries /.DS_Store
/backup /db /dump

# CMS-specific (Backdrop, Drupal):
/core/install.php /core/CHANGELOG.txt /user/login /user/password
/core/modules/system/system.info /node /filter/tips /update.php

# Java/Spring (eMuseum, etc.):
/actuator /actuator/env /actuator/health /health /env /info /trace
/jolokia /heapdump /swagger /console /manager /api /rest

# Check status codes with:
curl -s -k -o /dev/null -w "%{http_code}" --connect-timeout 5 --max-time 10 "https://{domain}{path}"
```

**Security Headers:**
```bash
curl -s -k -I https://{domain}/ --connect-timeout 10 --max-time 15
# Check for: Content-Security-Policy, Strict-Transport-Security,
# X-Content-Type-Options, X-Frame-Options, Referrer-Policy,
# Permissions-Policy, X-XSS-Protection
```

**CORS Misconfiguration:**
```bash
curl -s -k -I -H "Origin: https://evil.com" https://{domain}/ | grep -i "access-control"
curl -s -k -I -H "Origin: null" https://{domain}/ | grep -i "access-control"
```

**Cookie Security:**
```bash
curl -s -k -v https://{domain}/ 2>&1 | grep -i "set-cookie"
# Check: Secure, HttpOnly, SameSite, Domain scope
```

**HTTP Methods:**
```bash
curl -s -k -X TRACE -D- https://{domain}/ --connect-timeout 10 --max-time 15 | head -10
curl -s -k -X OPTIONS -I https://{domain}/ | grep -i "allow"
curl -s -k -X PUT -I https://{domain}/ | head -1
curl -s -k -X DELETE -I https://{domain}/ | head -1
```

**WAF Detection:**
```bash
curl -s -k -I -H "User-Agent: sqlmap/1.0" https://{domain}/ | head -5
curl -s -k -I "https://{domain}/?id=1'+OR+1=1--" | head -5
```

**Open Redirects:**
```bash
curl -s -k -I "https://{domain}/?redirect=https://evil.com" | grep -i location
curl -s -k -I "https://{domain}/?url=https://evil.com" | grep -i location
```

**Source Code Analysis:**
```bash
curl -s -k https://{domain}/ --connect-timeout 10 --max-time 20 | \
  grep -iE "api[_-]?key|password|secret|internal|192\.168|10\.|TODO|FIXME|DEBUG" | head -20
# Check for external scripts without SRI
curl -s -k https://{domain}/ | grep -oE 'src="https?://[^"]*"' | head -20
```

### What to Look For
- WordPress REST API user enumeration
- Login pages over HTTP (no TLS)
- TRACE method enabled
- Missing HSTS and CSP
- No WAF protection
- Sensitive files accessible (install scripts, .git, .env)
- Server/CMS version disclosure
- External scripts without SRI (supply chain risk)

---

## Agent 3: DNS & Infrastructure

### Tests to Run

**Zone Transfer Attempt:**
```bash
dig +short NS {domain}
dig @{ns1} {domain} AXFR
dig @{ns2} {domain} AXFR
```

**Comprehensive Record Enumeration:**
```bash
dig +short A {domain}
dig +short AAAA {domain}
dig +short MX {domain}
dig +short NS {domain}
dig +short SOA {domain}
dig +short TXT {domain}
dig +short CAA {domain}
# SRV records for common services:
dig +short SRV _sip._tcp.{domain}
dig +short SRV _sipfederationtls._tcp.{domain}
dig +short SRV _autodiscover._tcp.{domain}
```

**DNSSEC Validation:**
```bash
dig +dnssec {domain}
dig +short DNSKEY {domain}
dig DS {domain} +short
```

**Wildcard and Subdomain Enumeration:**
```bash
dig +short A thisdoesnotexist12345.{domain}
dig +short A randomsubdomain67890.{domain}
# Brute force 60+ common subdomains:
for sub in www mail blog shop store api dev staging test admin portal app cdn ftp vpn remote internal corp office hr finance intranet owa webmail cpanel sso auth helpdesk ticket monitor grafana kibana elastic jenkins gitlab jira confluence wiki docs calendar crm erp backup files media images assets static mobile secure login dashboard panel billing support status health; do
  result=$(dig +short A ${sub}.{domain} 2>/dev/null)
  if [ -n "$result" ]; then echo "${sub}.{domain} -> $result"; fi
done
```

**Nameserver Security:**
```bash
dig @{ns1} version.bind chaos txt
dig @{ns1} google.com A +recurse
```

**TLS Deep Analysis (for each host):**
```bash
echo | openssl s_client -connect {domain}:443 -servername {domain} 2>/dev/null | \
  openssl x509 -noout -text 2>/dev/null | \
  grep -E "Subject:|Issuer:|Not Before:|Not After:|Public-Key:|DNS:" | head -20
# TLS version support:
echo | openssl s_client -connect {domain}:443 -servername {domain} -tls1 2>&1 | head -3
echo | openssl s_client -connect {domain}:443 -servername {domain} -tls1_1 2>&1 | head -3
echo | openssl s_client -connect {domain}:443 -servername {domain} -tls1_2 2>&1 | head -3
echo | openssl s_client -connect {domain}:443 -servername {domain} -tls1_3 2>&1 | head -3
# Check SANs:
echo | openssl s_client -connect {domain}:443 -servername {domain} 2>/dev/null | \
  openssl x509 -noout -ext subjectAltName 2>/dev/null
```

**Management Port Scanning:**
```bash
for port in 8080 8443 8888 9090 9200 3000 4000 5000 2082 2083 2086 2087 10000 22 21; do
  code=$(curl -s -k -o /dev/null -w "%{http_code}" --connect-timeout 3 --max-time 5 \
    "https://{domain}:${port}/" 2>/dev/null)
  if [ "$code" != "000" ]; then echo "Port $port responded: $code"; fi
done
```

**Reverse DNS and Hosting:**
```bash
dig +short -x {ip_address}
# Check WHOIS if available:
whois {domain} 2>/dev/null | grep -iE "registrar|creation|expir|name server|status|updated" | head -15
```

**IPv6:**
```bash
dig +short AAAA {domain}
dig +short AAAA www.{domain}
```

### What to Look For
- Zone transfers allowed (CRITICAL)
- No DNSSEC
- Wildcard DNS catching all subdomains
- Certificate mismatches (wrong cert on subdomain)
- TLS 1.0/1.1 still accepted
- Management ports responding
- Exposed dev/staging/admin subdomains
- Split-brain configurations (different content on HTTP vs HTTPS)

---

## Senior Review Framework

After all 3 agents return, apply this review to every finding:

### Severity Calibration

For each finding, ask:
1. **Is this technically accurate?** (confirmed / false / partially true)
2. **Is this exploitable in practice?** Not theoretical -- could an attacker actually use this today?
3. **What is the real-world organizational damage?** Data breach, financial loss, reputational harm, or just a scanner flag?
4. **What is the attack chain?** Does this require chaining with other vulnerabilities?

### Severity Ratings

| Rating | Criteria |
|--------|----------|
| CRITICAL | Directly exploitable, requires no chaining, could cause significant damage NOW |
| HIGH | Exploitable with minimal effort, real organizational impact |
| MEDIUM | Real but requires specific conditions, or defense-in-depth gap |
| LOW | Best practice gap, minimal real-world exploitation path |
| INFORMATIONAL | Observation, positive finding, or accepted risk |

### Common Overrated Findings

These are frequently rated Critical/High but are usually Medium or Low:

| Finding | Why It's Overrated |
|---------|-------------------|
| HTTP TRACE enabled | Modern browsers block JS TRACE since ~2010. Unexploitable without XSS + IE8 |
| No DNSSEC | Aspirational best practice. Modern resolvers mitigate cache poisoning |
| No CSP | Defense-in-depth. No impact without an existing XSS vulnerability |
| No HSTS | Site redirects HTTP to HTTPS. SSL stripping requires active MITM position |
| Missing X-Content-Type-Options | Requires uploading malicious content first (needs another vuln) |
| CSRF on anonymous forms | CSRF on search/login forms has no meaningful security impact |
| Dangling cert subdomains (no DNS) | No DNS records = nothing to take over |
| html5shiv from googlecode.com | Usually in IE conditional comments. Google owns the domain |

### Common Underrated Findings

These are frequently missed or rated too low:

| Finding | Why It Matters |
|---------|---------------|
| Email gateway bypass via fallback MX | Attackers can skip all email security by delivering directly to M365 |
| M365 user enumeration | Silent, no alerts. Builds verified target lists for phishing |
| SPF near 10 DNS lookup limit | One more service breaks ALL email authentication |
| No DMARC reporting | Zero visibility into domain spoofing. Flying blind |
| Unregistered lookalike domains | Cheap and effective phishing vector |
| No MTA-STS | Email-in-transit interception for wire transfer modification |

### Evidence Standard

**Only state what you can verify.** If you lack forensic data from a prior incident:
- DO say: "This attack path is open and exploitable today"
- DO say: "This is a plausible vector that should be closed regardless"
- DO NOT say: "This is likely how the attack happened"
- DO NOT say: "This may have been the attack vector"
- DO NOT attribute past incidents to specific findings without forensic evidence

---

## Output Format

Structure the final report as:

```
Title + Domain + Date + Auditor

EXECUTIVE SUMMARY
- Finding counts by severity
- Top 3 most important issues
- Overall grade (A through F)
- Note on methodology (external-only, no authenticated testing)

INFRASTRUCTURE DISCOVERED
- Primary website (host, stack, CMS, cert)
- Subdomain inventory (all found subdomains with IPs and tech)
- Email infrastructure (MX, SPF, DKIM inventory, DMARC, gateway)
- Identity systems (M365/Google tenant info)
- DNS infrastructure (registrar, nameservers, DNSSEC status)
- Third-party services detected

CRITICAL FINDINGS (with attack scenarios and remediation)
HIGH FINDINGS
MEDIUM FINDINGS
LOW FINDINGS

POSITIVE FINDINGS (controls working correctly)
- List everything that passed -- this matters for credibility

COMPOUND RISK SCENARIOS
- Chain multiple findings into realistic attack paths
- State clearly what is validated vs hypothesized

TLS/SSL ASSESSMENT (table format)
EMAIL SECURITY SUMMARY (table format)

REMEDIATION PRIORITY
- Phase 1: Immediate (this week)
- Phase 2: Short term (weeks 2-4)
- Phase 3: Medium term (month 2+)

METHODOLOGY
- What was tested and how
- Tools used
- Scope limitations

APPENDIX
- Subdomains tested
- Domain registration details
```

---

## Common Mistakes

- **Inflating severity** to create urgency. Rate by real-world exploitability, not theoretical risk
- **Speculating about past incidents** without forensic evidence
- **Missing the email layer entirely** -- email security is where most organizational damage happens (BEC, wire fraud)
- **Ignoring positive findings** -- listing what works builds credibility and shows thoroughness
- **Not testing subdomains independently** -- each subdomain can have different security posture
- **Skipping the M365 tenant check** -- many orgs have forgotten M365 tenants with enumerable users
- **Treating all missing headers equally** -- no HSTS is a real gap; no Permissions-Policy on a blog is noise
- **Not resolving the full SPF chain** -- surface-level SPF checks miss the DNS lookup count problem
- **Copying CVE lists without verifying applicability** -- Apache CVEs require specific modules; list them as conditional
