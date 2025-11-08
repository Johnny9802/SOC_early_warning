/**
 * Test script for Priority Scoring System
 * Inserts sample CVEs with different priority levels to test the system
 */

const { vulnerabilityOps } = require('./src/database/postgres');
const logger = require('./src/utils/logger');


const sampleCVEs = [
  {
    cve_id: 'CVE-2025-99901',
    summary: 'Critical Remote Code Execution in Palo Alto PAN-OS',
    description: 'A critical vulnerability in Palo Alto Networks PAN-OS allows unauthenticated remote attackers to execute arbitrary code',
    cvss_score: 9.8,
    severity: 'critical',
    vulnerable_products: ['Palo Alto Networks PAN-OS 10.2', 'PAN-OS 11.0'],
    references: ['https://security.paloaltonetworks.com/CVE-2025-99901'],
    source: 'TEST_DATA',
    published_at: new Date('2025-10-10'),
    priority_score: 95, // High: CVSS(39) + EPSS(21) + Device(20) + APT(15)
    epss_score: 0.85,
    epss_percentile: 95.5,
    affects_configured_device: true,
    exploit_available: true,
    apt_groups: ['APT28']
  },
  {
    cve_id: 'CVE-2025-99902',
    summary: 'Authentication Bypass in Cisco Firepower',
    description: 'An authentication bypass vulnerability in Cisco Firepower Management Center allows privilege escalation',
    cvss_score: 8.1,
    severity: 'high',
    vulnerable_products: ['Cisco Firepower Management Center 7.2'],
    references: ['https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-fmc-bypass-99902'],
    source: 'TEST_DATA',
    published_at: new Date('2025-10-12'),
    priority_score: 82, // CVSS(32) + EPSS(15) + Device(20) + APT(15)
    epss_score: 0.60,
    epss_percentile: 88.2,
    affects_configured_device: true,
    exploit_available: true,
    apt_groups: ['APT41']
  },
  {
    cve_id: 'CVE-2025-99903',
    summary: 'Email Spoofing in Cisco ESA',
    description: 'Cisco Email Security Appliance is vulnerable to email header injection attacks',
    cvss_score: 7.5,
    severity: 'high',
    vulnerable_products: ['Cisco Email Security Appliance 14.2', 'Cisco ESA 15.0'],
    references: ['https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-esa-spoofing-99903'],
    source: 'TEST_DATA',
    published_at: new Date('2025-10-13'),
    priority_score: 70, // CVSS(30) + EPSS(12) + Device(20) + APT(8)
    epss_score: 0.48,
    epss_percentile: 75.1,
    affects_configured_device: true,
    exploit_available: false,
    apt_groups: []
  },
  {
    cve_id: 'CVE-2025-99904',
    summary: 'SQL Injection in Generic Web Application',
    description: 'SQL injection vulnerability in a random web application not affecting configured devices',
    cvss_score: 9.1,
    severity: 'critical',
    vulnerable_products: ['GenericApp 2.0'],
    references: ['https://example.com/CVE-2025-99904'],
    source: 'TEST_DATA',
    published_at: new Date('2025-10-11'),
    priority_score: 49, // CVSS(36) + EPSS(13) + No Device(0) + No APT(0)
    epss_score: 0.52,
    epss_percentile: 82.0,
    affects_configured_device: false,
    exploit_available: false,
    apt_groups: []
  },
  {
    cve_id: 'CVE-2025-99905',
    summary: 'Information Disclosure in Windows Server (Not in our devices)',
    description: 'An information disclosure vulnerability in Windows Server',
    cvss_score: 5.3,
    severity: 'medium',
    vulnerable_products: ['Microsoft Windows Server 2019'],
    references: ['https://msrc.microsoft.com/update-guide/en-US/vulnerability/CVE-2025-99905'],
    source: 'TEST_DATA',
    published_at: new Date('2025-10-09'),
    priority_score: 21, // CVSS(21) + No EPSS(0) + No Device(0) + No APT(0)
    epss_score: 0.01,
    epss_percentile: 15.2,
    affects_configured_device: false,
    exploit_available: false,
    apt_groups: []
  }
];

async function testPriorityScoring() {
  logger.info('🧪 Testing Priority Scoring System\n');

  try {
    // Insert sample CVEs
    logger.info('📥 Inserting sample CVEs...');
    for (const cve of sampleCVEs) {
      await vulnerabilityOps.upsert(cve);
      logger.info(`   ✅ Inserted ${cve.cve_id} (Priority: ${cve.priority_score})`);
    }

    logger.info('\n✅ Sample data inserted successfully!');
    logger.info('\n📊 Priority Distribution:');
    logger.info(`   CVE-2024-99901 (Palo Alto): Priority 95 - Affects Device ✓, APT28 ✓`);
    logger.info(`   CVE-2024-99902 (Cisco FP):  Priority 82 - Affects Device ✓, APT41 ✓`);
    logger.info(`   CVE-2024-99903 (Cisco ESA): Priority 70 - Affects Device ✓`);
    logger.info(`   CVE-2024-99904 (Generic):   Priority 49 - No Device Match`);
    logger.info(`   CVE-2024-99905 (Windows):   Priority 21 - No Device Match`);

    logger.info('\n🔍 Testing API Endpoint...');
    logger.info('Run: curl http://localhost:3001/api/vulnerabilities/prioritized?limit=10&minScore=70');

    logger.info('\n✅ Test complete! Now test the /api/vulnerabilities/prioritized endpoint');

  } catch (error) {
    logger.error('❌ Test failed:', error.message);
    logger.error(error.stack);
    process.exit(1);
  }

  process.exit(0);
}

testPriorityScoring();
