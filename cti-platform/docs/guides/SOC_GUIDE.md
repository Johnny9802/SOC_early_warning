# CTI Platform - SOC Operations Guide

## Overview
This Cyber Threat Intelligence (CTI) Platform is designed for Security Operations Center (SOC) analysts to efficiently analyze, track, and respond to cyber threats.

---

## 🚀 Key Features for SOC Teams

### 1. **IOC Scanner** (Detection Tab)
Scan suspicious indicators of compromise (IOCs):
- **IP Addresses**: Check for malicious IPs using VirusTotal & AbuseIPDB
- **Domains**: Identify phishing/malicious domains
- **File Hashes**: Verify file integrity and detect malware

**Export Options**:
- YARA Rules (for file detection)
- Sigma Rules (for SIEM integration)
- Trellix Expert Rules (for EDR/XDR platforms)

### 2. **Windows CVE Tracker** (CVE Tab)
Monitor critical Windows vulnerabilities with:
- **CVSS Scoring**: Critical (9.0+), High (7.0-9.0), Medium (4.0-7.0)
- **MITRE ATT&CK Mapping**: See which tactics/techniques are used
- **APT Groups**: Identify which threat actors exploit each CVE
- **EPSS Scores**: Exploit prediction probability
- **Exploit Status**: Know if actively exploited in the wild
- **Patch Availability**: Check if vendor patch is available

**SOC Use Cases**:
1. Prioritize patching based on EPSS scores and exploitation status
2. Hunt for APT group TTPs in your environment
3. Create detection rules for MITRE ATT&CK techniques
4. Cross-reference with your vulnerability scanner data

### 3. **Quick Export Functions** (Overview Tab)
Export threat intelligence in multiple formats:

#### IOC Export (Plain Text)
```
8.8.8.8
malicious-domain.com
44d88612fea8a8f36de82e1278abb02f
```
- Use for firewall blacklists, DNS blocklists, or EDR feeds

#### STIX 2.1 Export (JSON)
```json
{
  "type": "bundle",
  "objects": [
    {
      "type": "indicator",
      "pattern": "[ipv4-addr:value = '8.8.8.8']",
      "indicator_types": ["malicious-activity"]
    }
  ]
}
```
- Import into MISP, OpenCTI, or other TIP platforms
- Share with ISACs/ISAOs
- Integrate with SOAR playbooks

### 4. **Threat Analytics** (Overview Tab)
Real-time metrics for SOC dashboards:
- Total scans performed
- Malicious vs. clean indicators
- Geographic threat distribution
- IOC type breakdown (IP/Domain/Hash)

---

## 📊 SOC Workflow Examples

### Scenario 1: Analyzing Suspicious IP
1. Go to **Detection Tab**
2. Select "IP Address" type
3. Enter IP: `192.0.2.1`
4. Review results:
   - VirusTotal detections
   - AbuseIPDB confidence score
   - Geographic origin
5. Export to Sigma rule for SIEM detection

### Scenario 2: Responding to CVE Alert
1. Go to **CVE Tab**
2. Search for CVE ID (e.g., `CVE-2024-21412`)
3. Review intelligence:
   - **CVSS**: 9.8 (Critical)
   - **EPSS**: 89% exploitation probability
   - **APT Groups**: Lazarus Group, APT41
   - **MITRE ATT&CK**: T1210 (Exploitation of Remote Services)
4. Actions:
   - Prioritize immediate patching
   - Hunt for T1210 indicators in EDR
   - Create Sigma rules for related techniques
   - Check if your Windows systems are affected

### Scenario 3: Threat Hunting Campaign
1. **Overview Tab**: Export all malicious IOCs detected this week
2. **Detection Tab**: Bulk scan suspicious domains from phishing emails
3. **CVE Tab**: Review actively exploited vulnerabilities
4. Export STIX bundle to share with threat intelligence team
5. Create detection rules using exported YARA/Sigma formats

---

## 🔗 Integration Points

### SIEM Integration (Splunk, Elastic, QRadar)
- Export Sigma rules from Detection tab
- Import into SIEM for automated alerting
- Use threat analytics data for dashboard KPIs

### SOAR Integration (Phantom, Demisto, Cortex XSOAR)
- Use API endpoints for automated IOC scanning
- Export STIX data for playbook enrichment
- Automate CVE prioritization based on EPSS scores

### Ticketing Systems (Jira, ServiceNow)
- Reference CVE IDs with full intelligence data
- Attach exported IOC lists to incident tickets
- Link MITRE ATT&CK techniques to investigation notes

### EDR/XDR Platforms (CrowdStrike, SentinelOne, Trellix)
- Export Trellix Expert Rules for endpoint detection
- Use YARA rules for file-based hunting
- Import IOC blocklists

---

## 🎯 MITRE ATT&CK Usage

CVE intelligence includes mapped tactics/techniques:
- **T1566.001**: Phishing - Spearphishing Attachment
- **T1204.002**: User Execution - Malicious File
- **T1210**: Exploitation of Remote Services
- **T1190**: Exploit Public-Facing Application

**How to use**:
1. Identify techniques associated with CVEs
2. Hunt for technique indicators in your environment
3. Create detections using Sigma/YARA for these techniques
4. Map coverage in ATT&CK Navigator

---

## 📈 Best Practices

### Daily Operations
- [ ] Check **Overview Tab** for new malicious indicators
- [ ] Review **CVE Tab** for critical/high severity vulnerabilities
- [ ] Export and share threat intel with team (STIX format)
- [ ] Scan suspicious IOCs from alerts in **Detection Tab**

### Weekly Operations
- [ ] Analyze threat trends in **Trends Tab**
- [ ] Export IOC blocklists for network security devices
- [ ] Review geographic threat origins in **Geographic Tab**
- [ ] Update SIEM detection rules with new Sigma exports

### Monthly Operations
- [ ] Audit CVE patch status for your environment
- [ ] Review APT group activity trends
- [ ] Share STIX bundles with external partners
- [ ] Update threat intelligence playbooks

---

## 🔐 Data Privacy & Security

- **API Keys**: Stored in `.env` file (never commit to git)
- **Database**: SQLite local database (`cti_platform.db`)
- **Rate Limiting**: CVE API limited to 30 requests/hour
- **No PII**: Platform only processes technical indicators

---

## 🆘 Troubleshooting

### CVE Data Not Loading
- Check rate limit status in backend logs
- Verify CVEFEED_API_KEY in `.env` file
- Platform uses mock data if API is unavailable

### AI Chat Not Working
- Ensure Groq or Gemini API key is configured
- Check backend logs for API errors
- Select different AI provider in chat interface

### Export Not Working
- Check browser's download permissions
- Verify scan results exist before exporting
- Review browser console for errors

---

## 📞 Support & Resources

### External Resources
- **MITRE ATT&CK**: https://attack.mitre.org
- **CVE Database**: https://nvd.nist.gov
- **STIX 2.1 Spec**: https://oasis-open.github.io/cti-documentation/
- **Sigma Rules**: https://github.com/SigmaHQ/sigma

### Platform API Endpoints
```
GET  /api/threat/analytics    - Get threat statistics
GET  /api/threat/scans         - Get scan history
POST /api/threat/scan          - Scan IOC
POST /api/threat/export        - Export detection rule
GET  /api/cve/windows          - Get Windows CVEs
GET  /api/cve/details/:id      - Get CVE details
POST /api/chat/message         - AI assistant chat
```

---

## 🎓 Training Resources

### For Junior SOC Analysts
1. Start with **Detection Tab** to learn IOC analysis
2. Review CVE severity ratings (CVSS scores)
3. Understand export formats (YARA, Sigma, STIX)
4. Practice threat hunting workflows

### For Senior SOC Analysts
1. Integrate exports with existing security stack
2. Correlate CVE intelligence with vulnerability scans
3. Create custom detection rules based on MITRE ATT&CK
4. Share STIX bundles with ISACs

### For SOC Managers
1. Monitor **Overview Tab** for KPIs
2. Review geographic threat distribution
3. Track malicious detection rates
4. Export reports for stakeholders

---

**Version**: 1.0
**Last Updated**: 2024
**Platform**: CTI Platform - Cyber Threat Intelligence
