# 🔌 API EXAMPLES - NCSCC Integration

## 📡 BASE URL
```
http://localhost:3001
```

---

## 1️⃣ NCSCC ENDPOINTS

### Get Active Attacks (All Countries)
```bash
curl -s http://localhost:3001/api/ncscc/active-attacks?limit=100 | jq
```

**Response**:
```json
{
  "success": true,
  "data": {
    "attacks": [
      {
        "id": "cvefeed-CVE-2024-12345",
        "name": "CVE-2024-12345",
        "severity": "critical",
        "cvssScore": 9.8,
        "epssScore": 0.85,
        "destinationCountry": "IT",
        "attackType": "vulnerability_exploitation",
        "status": "active",
        "source": "CVEFeed",
        "sources": [
          {
            "name": "CVEFeed",
            "url": "https://cvefeed.io/vuln/CVE-2024-12345",
            "confidence": 95
          },
          {
            "name": "NIST NVD",
            "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-12345",
            "confidence": 100
          }
        ]
      }
    ],
    "totalCount": 156,
    "dataSources": [
      { "name": "OpenCTI", "status": "active" },
      { "name": "CVEFeed", "status": "active" },
      { "name": "AlienVault OTX", "status": "active" }
    ]
  }
}
```

---

### Get Attacks for Specific Country
```bash
# Italy
curl -s "http://localhost:3001/api/ncscc/active-attacks?country=IT&limit=100" | jq '.data.totalCount'

# United States
curl -s "http://localhost:3001/api/ncscc/active-attacks?country=US&limit=100" | jq '.data.totalCount'

# United Kingdom
curl -s "http://localhost:3001/api/ncscc/active-attacks?country=UK&limit=100" | jq '.data.totalCount'
```

**With Filtering**:
```bash
# Italy, Critical only, last 7 days
curl -s "http://localhost:3001/api/ncscc/active-attacks?country=IT&severity=critical&timeRange=7d" | jq
```

---

### Health Check
```bash
curl -s http://localhost:3001/api/ncscc/health | jq
```

**Response**:
```json
{
  "success": true,
  "data": {
    "status": "operational",
    "services": {
      "openCTI": true,
      "cveFeed": true,
      "misp": false,
      "shodan": true,
      "greynoise": true,
      "otx": true,
      "ipinfo": true
    },
    "healthyServices": 6,
    "totalServices": 7
  }
}
```

---

### APT Groups
```bash
curl -s "http://localhost:3001/api/ncscc/apt-groups?limit=50" | jq
```

**Response**:
```json
{
  "success": true,
  "data": {
    "groups": [
      {
        "id": "apt28",
        "name": "APT28",
        "aliases": ["Fancy Bear", "Sofacy", "Sednit"],
        "sophistication": "advanced",
        "campaigns": 45,
        "lastSeen": "2024-10-12T10:00:00Z",
        "source": "OpenCTI"
      }
    ],
    "totalCount": 28
  }
}
```

---

## 2️⃣ CVEFEED DIRECT ACCESS

### Recent CVEs (Last 7 Days)
```javascript
// backend/src/services/cvefeed.enhanced.service.js
const CVEFeedService = require('./services/cvefeed.enhanced.service');
const cveFeed = new CVEFeedService();

// Get recent CVEs
const recentCVEs = await cveFeed.getRecentCVEs({
  limit: 50,
  days: 7,
  severity: 'high' // 'critical', 'high', 'medium', 'low'
});

console.log(`Found ${recentCVEs.length} recent high-severity CVEs`);
```

**Result**:
```javascript
[
  {
    cve_id: 'CVE-2024-12345',
    cvss_score: 8.8,
    epss_score: 0.72,
    epss_percentile: 95.3,
    severity: 'HIGH',
    exploited_in_wild: true,
    published: '2024-10-10T10:00:00Z',
    description: 'Remote code execution vulnerability...',
    priority_score: 92,
    nvd_url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-12345',
    cvefeed_url: 'https://cvefeed.io/vuln/CVE-2024-12345'
  }
]
```

---

### Trending CVEs (Most Discussed)
```javascript
const trendingCVEs = await cveFeed.getTrendingCVEs(20);

console.log('Top trending vulnerabilities:');
trendingCVEs.forEach(cve => {
  console.log(`${cve.cve_id}: ${cve.cvss_score} CVSS, ${(cve.epss_score * 100).toFixed(1)}% EPSS`);
});
```

---

### High EPSS CVEs (Likely to be Exploited)
```javascript
// Get CVEs with >70% exploit probability
const highRiskCVEs = await cveFeed.getHighEPSSCVEs(0.7, 30);

console.log(`Found ${highRiskCVEs.length} CVEs with high exploit probability`);
highRiskCVEs.forEach(cve => {
  console.log(`${cve.cve_id}: ${(cve.epss_score * 100).toFixed(1)}% exploit probability`);
});
```

---

### CISA KEV (Known Exploited Vulnerabilities)
```javascript
const kevList = await cveFeed.getCISAKEV(50);

console.log('CISA Known Exploited Vulnerabilities:');
kevList.forEach(cve => {
  console.log(`${cve.cve_id} - Actively exploited in the wild`);
});
```

---

### CVE Search by Keyword
```javascript
// Search for specific vulnerability types
const sqlInjectionCVEs = await cveFeed.searchCVEs('SQL injection', 50);
const rceCVEs = await cveFeed.searchCVEs('remote code execution', 50);
const ransomwareCVEs = await cveFeed.searchCVEs('ransomware', 30);
```

---

### Country-Specific CVEs
```javascript
// Get CVEs relevant to specific country
const italyCVEs = await cveFeed.getCVEsForCountry('IT', { limit: 50 });
const usCVEs = await cveFeed.getCVEsForCountry('US', { limit: 50 });

console.log(`Italy: ${italyCVEs.length} relevant CVEs`);
console.log(`USA: ${usCVEs.length} relevant CVEs`);
```

---

## 3️⃣ OPENCTI GRAPHQL

### Campaigns with Techniques
```javascript
const OpenCTIService = require('./services/opencti.service');
const opencti = new OpenCTIService();

// Get campaigns with associated MITRE ATT&CK techniques
const campaigns = await opencti.getCampaignsWithTechniques(30);

campaigns.forEach(campaign => {
  console.log(`Campaign: ${campaign.name}`);
  console.log(`  Objective: ${campaign.objective}`);
  console.log(`  Techniques: ${campaign.techniques.map(t => t.mitre_id).join(', ')}`);
  console.log(`  Actors: ${campaign.threat_actors.map(a => a.name).join(', ')}`);
  console.log(`  Tools: ${campaign.tools.map(t => t.name).join(', ')}`);
  console.log('---');
});
```

**Output**:
```
Campaign: Operation Aurora 2.0
  Objective: Espionage targeting defense contractors
  Techniques: T1566.001, T1059.001, T1071.001, T1003.001
  Actors: APT1, Comment Crew
  Tools: Mimikatz, Cobalt Strike, PowerShell Empire
---
```

---

### GraphQL Raw Query Example
```javascript
const axios = require('axios');

const query = `
  query GetCampaignsWithTechniques($limit: Int!) {
    campaigns(first: $limit, orderBy: created, orderMode: desc) {
      edges {
        node {
          id
          name
          attackPatterns {
            edges {
              node {
                name
                x_mitre_id
                killChainPhases {
                  edges {
                    node {
                      kill_chain_name
                      phase_name
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }
`;

const response = await axios.post(
  'http://localhost:8080/graphql',
  {
    query,
    variables: { limit: 10 }
  },
  {
    headers: {
      'Authorization': 'Bearer YOUR_OPENCTI_TOKEN_HERE',
      'Content-Type': 'application/json'
    }
  }
);

console.log(JSON.stringify(response.data, null, 2));
```

---

## 4️⃣ MISP (If Configured)

### Recent Threat Events
```javascript
const MISPService = require('./services/misp.service');
const misp = new MISPService();

if (misp.isConfigured()) {
  // Get recent threat intelligence events
  const events = await misp.getRecentEvents({
    limit: 30,
    days: 30,
    tags: ['apt', 'malware', 'ransomware']
  });

  events.forEach(event => {
    console.log(`Event: ${event.info}`);
    console.log(`  Threat Level: ${event.threat_level_id}`);
    console.log(`  IOCs: ${event.attribute_count}`);
    console.log(`  Organization: ${event.orgc_name}`);
  });
}
```

---

### Search for Specific IOC
```javascript
// Search for IP address
const ipMatches = await misp.searchIOC('192.168.1.100');

// Search for hash
const hashMatches = await misp.searchIOC('5d41402abc4b2a76b9719d911017c592');

// Search for domain
const domainMatches = await misp.searchIOC('malicious-domain.com');

console.log(`Found ${ipMatches.length} matches for IP`);
```

---

### Get IOCs by Type
```javascript
// Get all malicious IPs
const maliciousIPs = await misp.getAttributes({
  type: 'ip-src',
  limit: 100,
  days: 30
});

// Get all malware hashes
const malwareHashes = await misp.getAttributes({
  type: 'md5',
  limit: 100,
  days: 30
});

// Get all malicious domains
const maliciousDomains = await misp.getAttributes({
  type: 'domain',
  limit: 100,
  days: 30
});
```

---

## 5️⃣ FRONTEND INTEGRATION

### React Component Example
```jsx
// frontend/src/components/CustomComponent.jsx
import { useState, useEffect } from 'react';

function ThreatDashboard() {
  const [threats, setThreats] = useState([]);
  const [country, setCountry] = useState('IT');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetchThreats();
  }, [country]);

  const fetchThreats = async () => {
    setLoading(true);
    try {
      const response = await fetch(
        `http://localhost:3001/api/ncscc/active-attacks?country=${country}&limit=100`
      );
      const data = await response.json();

      if (data.success) {
        setThreats(data.data.attacks);
      }
    } catch (error) {
      console.error('Failed to fetch threats:', error);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div>
      <select value={country} onChange={(e) => setCountry(e.target.value)}>
        <option value="IT">Italy</option>
        <option value="US">United States</option>
        <option value="UK">United Kingdom</option>
      </select>

      {loading ? (
        <p>Loading threats...</p>
      ) : (
        <div>
          <h2>{threats.length} threats for {country}</h2>
          {threats.map(threat => (
            <div key={threat.id}>
              <h3>{threat.name}</h3>
              <p>Severity: {threat.severity}</p>
              <p>Source: {threat.source}</p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
```

---

## 6️⃣ CURL EXAMPLES

### Get CVE Statistics
```bash
curl -s http://localhost:3001/api/ncscc/health | \
  jq '.data.services | to_entries | map({name: .key, enabled: .value})'
```

### Get Critical Attacks Only
```bash
curl -s "http://localhost:3001/api/ncscc/active-attacks?severity=critical&limit=20" | \
  jq '.data.attacks[] | {name, severity, cvss: .cvssScore, source}'
```

### Export to JSON
```bash
curl -s "http://localhost:3001/api/ncscc/active-attacks?country=IT&limit=1000" \
  > italy_threats_$(date +%Y%m%d).json
```

### Pretty Print with JQ
```bash
curl -s "http://localhost:3001/api/ncscc/active-attacks?limit=10" | \
  jq '.data.attacks[] | {
    id,
    name,
    severity,
    country: .destinationCountry,
    cvss: .cvssScore,
    epss: .epssScore,
    source
  }'
```

---

## 7️⃣ BATCH OPERATIONS

### Fetch All Countries in Parallel
```bash
#!/bin/bash

COUNTRIES=("IT" "US" "UK" "DE" "FR")

for country in "${COUNTRIES[@]}"; do
  (
    echo "Fetching $country..."
    count=$(curl -s "http://localhost:3001/api/ncscc/active-attacks?country=$country&limit=1000" | jq '.data.totalCount')
    echo "$country: $count threats"
  ) &
done

wait
```

---

## 8️⃣ ADVANCED FILTERING

### Combine Multiple Filters
```bash
# Critical threats in Italy, last 24 hours, with high EPSS
curl -s "http://localhost:3001/api/ncscc/active-attacks?\
country=IT&\
severity=critical&\
timeRange=24h&\
limit=100" | \
jq '.data.attacks[] | select(.epssScore > 0.7) | {name, cvss: .cvssScore, epss: .epssScore}'
```

---

## 9️⃣ MONITORING SCRIPT

```bash
#!/bin/bash
# monitor-threats.sh

while true; do
  clear
  echo "=== NCSCC Threat Monitor ==="
  echo "Time: $(date)"
  echo ""

  total=$(curl -s http://localhost:3001/api/ncscc/active-attacks?limit=1000 | jq '.data.totalCount')
  critical=$(curl -s "http://localhost:3001/api/ncscc/active-attacks?severity=critical&limit=1000" | jq '.data.totalCount')

  echo "Total Threats: $total"
  echo "Critical: $critical"
  echo ""
  echo "Recent CVEs:"
  curl -s http://localhost:3001/api/ncscc/active-attacks?source=CVEFeed&limit=5 | \
    jq -r '.data.attacks[] | "\(.name) - CVSS: \(.cvssScore)"'

  sleep 60
done
```

---

## 🔟 ERROR HANDLING

### Check Service Availability
```javascript
async function checkNCServiceHealth() {
  try {
    const response = await fetch('http://localhost:3001/api/ncscc/health');
    const data = await response.json();

    if (!data.success) {
      console.error('NCSCC service unhealthy');
      return false;
    }

    const { services, healthyServices, totalServices } = data.data;

    console.log(`Services: ${healthyServices}/${totalServices} healthy`);

    // Check critical services
    if (!services.openCTI && !services.cveFeed) {
      console.warn('⚠️ No primary threat sources available');
    }

    return healthyServices > 0;
  } catch (error) {
    console.error('Failed to check health:', error);
    return false;
  }
}
```

---

**Note**: Tutti gli esempi assumono che il backend sia in esecuzione su `localhost:3001` e che le API key siano configurate correttamente nel file `.env`.
