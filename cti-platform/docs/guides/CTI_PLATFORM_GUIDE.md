# CTI Platform User Guide

## Overview

The **Cyber Threat Intelligence (CTI) Platform** is a comprehensive security operations platform designed for SOC analysts, incident responders, and security professionals. It aggregates real-time threat intelligence from multiple authoritative sources to provide actionable insights for threat detection, vulnerability management, and security incident response.

### Who Is This Platform For?

- **Security Operations Centers (SOC)** - Real-time threat monitoring and incident response
- **Threat Intelligence Analysts** - Advanced threat actor tracking and campaign analysis
- **Incident Response Teams** - Rapid IOC validation and threat prioritization
- **Vulnerability Management Teams** - CVE tracking and patch prioritization
- **Security Leadership** - Executive dashboards and threat landscape visibility

### Key Capabilities

- Multi-source threat intelligence aggregation (OpenCTI, AlienVault OTX, VirusTotal, GreyNoise, AbuseIPDB, Shodan)
- Real-time APT campaign monitoring for government and critical infrastructure
- Automated CVE tracking with intelligence-driven prioritization
- Geographic threat visualization and geospatial analysis
- YARA/Sigma detection rule generation
- STIX 2.1 threat intelligence export
- Correlation of threat actors, malware, techniques (MITRE ATT&CK), and vulnerabilities

---

## Platform Sections

### 1. National Cyber Security Command Center

**Purpose:** Real-time monitoring of Advanced Persistent Threat (APT) campaigns targeting government entities, critical infrastructure, and national security assets.

**When to Use:**
- Monitoring active APT campaigns against governmental organizations
- National security threat assessments
- Attribution and threat actor profiling
- Critical infrastructure protection
- Executive security briefings

**Key Features:**
- **Dynamic Threat Level Indicator** - National risk assessment updated in real-time
- **APT Campaign Timeline** - Chronological view of active and historical campaigns with attribution
- **Attack Status Filtering** - Separate active threats from historical campaigns
- **Threat Actor Profiles** - Sophistication scoring, motivation analysis, and MITRE ATT&CK technique mapping
- **Attack Technique Analytics** - Trending TTP (Tactics, Techniques, Procedures) analysis
- **Sector Targeting Analysis** - Identify which government sectors are under attack
- **Auto-Refresh Controls** - Configurable intervals from 30 seconds to 30 minutes

**Use Cases:**
1. **Active Incident Response** - Filter by "Active" status to focus on ongoing campaigns requiring immediate action
2. **Threat Briefings** - Generate comprehensive reports on threat actor activity by country/sector
3. **Proactive Defense** - Identify trending attack techniques to update detection rules and defensive controls
4. **Attribution Analysis** - Correlate campaigns to known threat actors using OpenCTI/OTX intelligence

**Data Sources:** OpenCTI, AlienVault OTX, MITRE ATT&CK

---

### 2. Threat Actors

**Purpose:** Forensic analysis and attribution of threat actors, APT groups, and malware families.

**When to Use:**
- Investigating suspicious activity requiring attribution
- Building threat actor profiles for intelligence reports
- Understanding adversary capabilities and motivations
- Tracking malware families and their evolution
- Enriching IOCs with threat actor context

**Key Features:**
- **Threat Actor Cards** - Comprehensive profiles including aliases, sophistication level, motivation, and origin
- **Malware Family Database** - Detailed malware capabilities, variants, and associated threat actors
- **Search & Filter** - Quick lookup by actor name, alias, or malware family
- **Data Source Status** - Real-time indication of OpenCTI connectivity
- **Attribution Links** - Direct references to authoritative sources (MITRE, OpenCTI)

**Use Cases:**
1. **Incident Attribution** - Match observed IOCs and TTPs to known threat actors
2. **Intelligence Requirements** - Research specific APT groups targeting your sector
3. **Threat Modeling** - Understand adversary capabilities when planning defensive strategies
4. **Executive Reporting** - Provide context on who is targeting the organization and why

**Best Practices:**
- Cross-reference threat actors across multiple intelligence sources
- Update detection rules based on known actor TTPs
- Track actor sophistication trends over time
- Share intelligence with ISACs and peer organizations

**Data Sources:** OpenCTI Threat Intelligence Platform

---

### 3. CVE Tracker

**Purpose:** Comprehensive vulnerability intelligence with multi-source CVE data aggregation, severity assessment, and patch prioritization.

**When to Use:**
- Tracking newly disclosed vulnerabilities
- Prioritizing patch management activities
- Identifying vulnerabilities affecting your technology stack
- Correlating CVEs to active exploitation campaigns
- Building vulnerability intelligence feeds for SIEM/SOAR

**Key Features:**
- **Multi-Provider Support** - NVD, CVE.org, CIRCL, OpenCTI with automatic source selection
- **CVE Import Control** - Bulk import from NVD, OpenCTI, and other sources with year filtering (2020-2025)
- **Real-Time Data Badges** - Visual indicators showing live vs cached data status
- **Severity Filtering** - Critical, High, Medium, Low with CVSS scoring
- **Preset Categories** - Quick searches for Windows, Linux, Cisco, VMware, Apache, Docker, Kubernetes
- **Publication Timeline Chart** - Visualize CVE disclosure trends over time
- **CISA KEV Integration** - Highlight vulnerabilities in the Known Exploited Vulnerabilities catalog
- **APT Correlation** - Link CVEs to threat actors actively exploiting them

**Use Cases:**
1. **Emergency Patching** - Filter Critical/High severity CVEs affecting your infrastructure
2. **Threat-Informed Patching** - Prioritize CVEs linked to active APT exploitation
3. **Technology-Specific Tracking** - Monitor vulnerabilities for specific vendors (e.g., Windows, VMware)
4. **Compliance Reporting** - Track patch coverage and vulnerability exposure over time
5. **Threat Intelligence Enrichment** - Export CVE data to SIEM for correlation with events

**Best Practices:**
- Enable auto-refresh for critical infrastructure monitoring
- Import latest CVEs daily from NVD and OpenCTI
- Prioritize CISA KEV vulnerabilities for immediate patching
- Cross-reference with your asset inventory to assess exposure
- Use year filters to focus on recent vulnerabilities (2024-2025)

**Recommended Workflow:**
1. Import latest CVE data from multiple sources
2. Filter by severity (Critical + High) and your technology stack
3. Check for APT correlation indicators
4. Cross-reference with CISA KEV
5. Export high-priority CVEs to vulnerability management system

**Data Sources:** NVD, CVE.org, CIRCL, OpenCTI, CISA KEV

---

### 4. Geographic Threats

**Purpose:** Geospatial analysis of threat origins with interactive mapping, regional risk assessment, and geo-filtering capabilities.

**When to Use:**
- Identifying geographic sources of attacks
- Implementing geo-blocking policies
- Analyzing regional threat concentrations
- Supporting attribution through geolocation
- Presenting threat landscapes to executives

**Key Features:**
- **Interactive World Heatmap** - Color-coded threat density visualization with zoom/hover
- **Top 10 Countries Chart** - Bar chart of highest-threat origins
- **Country Focus Panel** - Detailed threat intelligence for selected countries with risk levels
- **Italy Regional Analysis** - Granular threat tracking across Italian regions
- **Google Maps & OpenStreetMap Integration** - Direct links to geographic locations
- **GeoJSON Export** - Export threat data for external mapping tools
- **Threat Level Classification** - Critical, High, Elevated, Medium, Low risk scoring
- **Recommended Actions** - Contextual mitigation guidance per geographic region

**Use Cases:**
1. **Perimeter Defense** - Identify high-risk countries for firewall geo-blocking rules
2. **Threat Prioritization** - Focus incident response on threats from critical-risk regions
3. **Regional Campaign Tracking** - Monitor for coordinated attacks from specific geolocations
4. **Compliance & Reporting** - Document geographic threat exposure for audits
5. **Executive Briefings** - Visual threat maps for leadership presentations

**Risk Level Interpretation:**
- **Critical (31+ threats)** - Activate geo-blocking, increase monitoring
- **High (16-30 threats)** - Increase alerting thresholds, track activity spikes
- **Elevated (8-15 threats)** - Add to watchlist, correlate in SIEM
- **Medium/Low (<8 threats)** - Standard monitoring, periodic review

**Best Practices:**
- Correlate geographic data with threat actor intelligence
- Don't rely solely on geolocation for attribution (VPNs, proxies)
- Cross-reference IP geolocation with ASN and organization data
- Update firewall rules quarterly based on threat landscape changes
- Document business-critical regions to avoid over-blocking

**Data Sources:** GreyNoise, IPInfo, AbuseIPDB, Shodan, OpenCTI

---

### 5. Detection (IOC Scanner)

**Purpose:** Real-time scanning of Indicators of Compromise (IOCs) using multiple threat intelligence platforms, with automated detection rule generation.

**When to Use:**
- Validating suspicious IPs, domains, or file hashes
- Triaging security alerts requiring IOC reputation checks
- Generating YARA/Sigma detection rules
- Investigating phishing campaigns or malware samples
- Building blocklists for firewall/proxy/EDR

**Key Features:**
- **Multi-Platform Support:**
  - **All Platforms** - Comprehensive scan across all services
  - **VirusTotal** - 70+ AV engines, file/domain/IP reputation
  - **AbuseIPDB** - IP abuse confidence scoring
  - **Shodan** - Internet-facing services and port scanning
  - **GreyNoise** - Internet noise vs targeted attack classification
  - **AlienVault OTX** - Community threat intelligence and pulses

- **Platform Selection Guide** - Built-in recommendations for which service to use based on IOC type
- **API Usage Dashboard** - Real-time quota tracking to prevent rate limit violations
- **SOC Playbook Actions** - Automated mitigation recommendations based on scan results
- **Detection Rule Export:**
  - YARA rules for file/malware detection
  - Sigma rules for SIEM correlation
  - Trellix (McAfee) rules for endpoint detection

- **Vendor Detection Breakdown** - Detailed analysis showing which AV engines flagged the IOC

**Platform Recommendations:**

| Platform | Best For | Supports |
|----------|----------|----------|
| **All Platforms** | Initial triage, maximum coverage | IP, Domain, Hash |
| **VirusTotal** | File hashes, domain reputation, historical data | IP, Domain, Hash |
| **AbuseIPDB** | IP reputation, abuse history, geolocation | IP only |
| **Shodan** | Open ports, services, vulnerabilities | IP only |
| **GreyNoise** | Distinguish noise from real threats, RIOT services | IP only |
| **AlienVault OTX** | Threat pulses, IOC context, related indicators | IP, Domain, Hash |

**Use Cases:**
1. **Alert Triage** - Quickly validate if an IP/domain from a security alert is malicious
2. **Phishing Investigation** - Check domains and IPs from suspicious emails
3. **Malware Analysis** - Lookup file hashes from EDR alerts or sandbox analysis
4. **Threat Hunting** - Proactively search for IOCs from threat intelligence reports
5. **Detection Rule Creation** - Generate YARA/Sigma rules for newly identified threats
6. **Blocklist Management** - Export malicious IOCs to firewall/DNS/proxy block lists

**Workflow Example:**
1. Select appropriate platform (use guide to decide)
2. Enter IOC (IP: 1.2.3.4, Domain: evil.com, Hash: abc123...)
3. Review scan results and detection rate
4. Check SOC Playbook Actions for mitigation steps
5. Export as YARA/Sigma rule if needed
6. Add to blocklist if malicious

**Best Practices:**
- Start with "All Platforms" for unknown/high-priority IOCs
- Use GreyNoise first for IP reputation to filter out noise
- Check API usage before bulk scanning operations
- Combine VirusTotal + AbuseIPDB for IP validation
- For hashes, VirusTotal is the gold standard
- Export STIX format from Overview tab for SOAR integration

**Data Sources:** VirusTotal, AbuseIPDB, Shodan, GreyNoise, AlienVault OTX

---

### 6. Intelligence Graph

**Purpose:** Visual correlation of threat actors, malware, MITRE ATT&CK techniques, vulnerabilities, and geographic hotspots to accelerate SOC decision-making.

**When to Use:**
- Understanding relationships between threats
- Identifying patterns in attack campaigns
- Prioritizing detection and response efforts
- Building threat models and attack scenarios
- Communicating complex threats to stakeholders

**Key Features:**
- **Summary Dashboard** - Total scans, malicious detections, top techniques, primary hotspots
- **Active Threat Landscape:**
  - Hotspot Regions (geographic threat concentration)
  - High-Risk Techniques (MITRE ATT&CK trending TTPs)
  - Repeated Indicators (frequently observed malicious IOCs)

- **Actor & Technique Relationships:**
  - Threat actor profiles with sophistication and motivation
  - MITRE ATT&CK technique mapping per actor
  - Target region analysis

- **Malware & MITRE Coverage:**
  - Malware family capabilities
  - Associated techniques per malware family
  - Cross-reference to threat actors

- **Technique Deep Dive:**
  - MITRE technique descriptions
  - Related CVEs leveraging the technique
  - Affected products/technologies
  - Severity scoring

- **Recommended Next Actions** - Context-aware mitigation and detection recommendations

**Use Cases:**
1. **Campaign Analysis** - Understand full scope of APT campaigns by correlating actors, malware, and techniques
2. **Detection Gap Analysis** - Identify MITRE techniques lacking detection coverage
3. **Threat Prioritization** - Focus on actors/techniques targeting your sector/geography
4. **Intelligence Reports** - Generate comprehensive threat landscape briefings
5. **Red Team Planning** - Model likely adversary techniques for tabletop exercises

**How to Read the Graph:**
- **Hotspot Regions** - Where malicious activity originates most frequently
- **Actor → Technique** - Which MITRE ATT&CK techniques to monitor based on actor activity
- **Malware → Technique** - Attack vectors and capabilities of known malware families
- **Technique → CVE** - Vulnerabilities being actively exploited with specific techniques

**Best Practices:**
- Review graph weekly to identify emerging trends
- Update detection rules based on top techniques
- Cross-reference with your MITRE ATT&CK coverage matrix
- Share intelligence with incident response team for context
- Use for threat briefings to non-technical stakeholders

**Data Sources:** OpenCTI, AlienVault OTX, NVD, MITRE ATT&CK, scan history

---

### 7. Overview (Dashboard Summary)

**Purpose:** Centralized dashboard providing real-time statistics, quick actions, and threat intelligence exports for SOC operations.

**When to Use:**
- Daily SOC morning briefings
- Exporting threat intelligence to SIEM/SOAR
- Generating executive reports
- Monitoring overall platform activity
- Tracking threat trends over time

**Key Features:**
- **Key Metrics:**
  - Total Scans (platform activity volume)
  - Malicious Detections (confirmed threats)
  - Countries Observed (geographic diversity)
  - Clean Scans (validated safe indicators)

- **Advanced Filtering:**
  - **Country Filter** - Focus on threats from specific nations
  - **Organization Filter** - Track threats from specific ISPs/ASNs
  - **Sample Counts** - See how many scans match your filters
  - **Reset Filters** - Quickly clear all filters

- **SOC Quick Actions:**
  - **Export IOCs** - Download malicious indicators as text file
  - **Export STIX** - Generate STIX 2.1 bundle for SIEM/SOAR integration
  - **Copy IOCs** - Copy malicious indicators to clipboard

- **Threat Intelligence Summary** - Contextualized alert with immediate action recommendations

- **Visualization:**
  - **Scan Types Distribution** - Pie chart of IP/Domain/Hash scans
  - **Top Threat Origins** - Bar chart of countries with most malicious activity

- **Recent Scans Table** - Live feed of latest IOC scans with status, detections, timestamp

**Use Cases:**
1. **Daily Briefings** - Quick overview of platform activity and threat landscape
2. **SIEM Integration** - Export STIX bundles for automated ingestion
3. **Incident Response** - Copy IOCs for quick firewall/proxy blocking
4. **Threat Reporting** - Filter by country/org to generate focused reports
5. **Executive Dashboards** - High-level metrics for leadership visibility

**Export Formats:**
- **IOC Export** - Plain text, one indicator per line (ideal for blocklists)
- **STIX 2.1** - Structured JSON with indicator metadata (SIEM/SOAR compatible)
- **Clipboard Copy** - Quick copy for manual investigation

**Filtering Workflow:**
1. Select country to focus on specific geographic threats
2. Optionally filter by organization (ISP/ASN) for granular analysis
3. Review updated metrics and filtered scan list
4. Export results in desired format
5. Reset filters to return to global view

**Best Practices:**
- Check Overview dashboard at start of each shift
- Use country filtering for targeted threat hunting
- Export STIX format for automated SIEM ingestion (daily/weekly)
- Track malicious detection rate trends over time
- Document significant threat surges for incident reports

**Data Sources:** Aggregated from all platform scans and threat intelligence feeds

---

## Getting Started

### First-Time Setup

1. **Configure API Keys** - In `.env` file, add keys for:
   - OpenCTI (OPENCTI_URL, OPENCTI_TOKEN)
   - AlienVault OTX (OTX_API_KEY)
   - VirusTotal (VIRUSTOTAL_API_KEY)
   - AbuseIPDB (ABUSEIPDB_API_KEY)
   - Shodan (SHODAN_API_KEY)
   - GreyNoise (GREYNOISE_API_KEY)

2. **Import Initial CVE Data** - Navigate to CVE Tracker → Import CVEs → Select year range → Start Import

3. **Verify OpenCTI Connection** - Check sidebar for "OpenCTI Online" status

4. **Run Initial IOC Scans** - Test Detection tab with known-good and known-bad indicators

### Recommended Daily Workflow

**Morning (Shift Start):**
1. Check **Overview** dashboard for overnight activity
2. Review **National Security** tab for new APT campaigns
3. Import latest CVEs in **CVE Tracker**
4. Check **Geographic Threats** for new hotspots

**During Shift (Alert Triage):**
1. Use **Detection** tab to validate suspicious IOCs from alerts
2. Cross-reference with **Threat Actors** for attribution
3. Check **Intelligence Graph** for related threats

**End of Day (Reporting):**
1. Export STIX bundle from **Overview** for SIEM
2. Update detection rules from **Intelligence Graph** recommendations
3. Review **Geographic Threats** for geo-blocking updates

---

## Data Sources & Status Indicators

### Real-Time Data Indicators

Throughout the platform, you'll see badges indicating data source status:

- **Green Badge (Live Data)** - Successfully connected to external API, real-time intelligence
- **Yellow Badge (Cached Data)** - Using previously cached data, API temporarily unavailable
- **Red Badge (Mock Data)** - API key not configured, sample data displayed
- **Database Icon** - Data retrieved from local database

### Ensuring Data Quality

1. **Monitor API Usage** - Detection tab shows daily quota consumption
2. **Check OpenCTI Status** - Sidebar displays connection health
3. **Import Fresh CVEs** - Use CVE Import Control for latest vulnerability data
4. **Review Last Updated Time** - National Security tab shows refresh timestamps

---

## Platform Integration

### SIEM/SOAR Integration

**Export Formats:**
- **STIX 2.1** - Standard threat intelligence format
- **Plain Text IOCs** - Simple indicator lists
- **YARA/Sigma Rules** - Detection rules for SIEM/EDR

**Integration Workflow:**
1. Configure scheduled exports from Overview dashboard
2. Use STIX format for automated ingestion
3. Import YARA/Sigma rules from Detection tab into SIEM
4. Set up webhooks for real-time threat feed (advanced)

### Collaboration & Information Sharing

- Export IOCs and reports for sharing with ISACs, CERTs
- Use STIX format for standardized threat intelligence exchange
- Document threat actor TTPs from Intelligence Graph for peer organizations
- Share geographic threat data with regional security communities

---

## Troubleshooting

### "Mock Data" or "API Unavailable" Messages

**Cause:** API keys not configured or invalid
**Solution:**
1. Check `.env` file for required API keys
2. Verify keys are valid and have sufficient quota
3. Restart backend service after updating keys

### OpenCTI Shows "Offline"

**Cause:** Connection issue with OpenCTI instance
**Solution:**
1. Verify OPENCTI_URL and OPENCTI_TOKEN in `.env`
2. Check network connectivity to OpenCTI server
3. Confirm OpenCTI instance is running and accessible

### CVE Import Fails

**Cause:** NVD API rate limits or network issues
**Solution:**
1. Wait 30 seconds between import requests
2. Use year filters to import smaller batches
3. Check backend logs for detailed error messages

### No Geographic Data Displayed

**Cause:** Missing GreyNoise or IPInfo API keys
**Solution:**
1. Add GREYNOISE_API_KEY and IPINFO_TOKEN to `.env`
2. Restart backend service
3. Perform new IOC scans to populate geographic data

---

## Best Practices Summary

### For SOC Analysts
- Start shifts with Overview dashboard review
- Use Detection tab for rapid alert triage
- Cross-reference IOCs with Threat Actors for attribution
- Export STIX bundles daily for SIEM enrichment

### For Threat Intelligence Analysts
- Monitor National Security tab for APT campaigns
- Review Intelligence Graph weekly for emerging patterns
- Track CVE Tracker for vulnerabilities linked to active threats
- Document trends in threat actor TTPs

### For Incident Responders
- Use Detection tab for IOC validation during incidents
- Check Geographic Threats for attack origin analysis
- Export YARA/Sigma rules for enhanced detection
- Correlate malware families in Intelligence Graph

### For Security Leadership
- Review Overview dashboard for executive metrics
- Use National Security tab for strategic threat briefings
- Monitor Geographic Threats for geopolitical risk assessment
- Track CVE Tracker critical vulnerabilities requiring investment

---

## Support & Documentation

### Additional Resources
- **MITRE ATT&CK Framework:** https://attack.mitre.org/
- **STIX 2.1 Specification:** https://oasis-open.github.io/cti-documentation/
- **CISA KEV Catalog:** https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- **OpenCTI Documentation:** https://www.opencti.io/docs

### Platform Documentation Files
- `QUICK_START.md` - Rapid setup guide
- `API_ENDPOINT_ANALYSIS_REPORT.md` - Backend API reference
- `OPENCTI_QUICKSTART.md` - OpenCTI integration guide
- `CVE_TRACKER_FIXED_REPORT.md` - CVE feature documentation

---

**Version:** 1.0.0
**Last Updated:** 2025
**Platform:** CTI Intelligence Platform
**Maintained By:** Security Operations Team
