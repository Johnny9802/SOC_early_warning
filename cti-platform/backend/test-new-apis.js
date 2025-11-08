/**
 * API Services Verification Script
 * Tests all 10 API services to verify they are properly configured
 */

require('dotenv').config();

const whoisxmlService = require('./src/services/whoisxml.service');
const vulnersService = require('./src/services/vulners.service');
const abusechService = require('./src/services/abusech.service');
const leak8Service = require('./src/services/leak8.service');
const otxService = require('./src/services/otx.service');
const greynoiseService = require('./src/services/greynoise.service');
const shodanService = require('./src/services/shodan.service');
const ipinfoService = require('./src/services/ipinfo.service');
const virusTotalService = require('./src/services/virustotal.service');
const OpenCTIService = require('./src/services/opencti.service');

console.log('\n╔══════════════════════════════════════════════════════════════╗');
console.log('║   CTI PLATFORM - API SERVICES VERIFICATION                   ║');
console.log('╚══════════════════════════════════════════════════════════════╝\n');

const services = [
  { name: 'VirusTotal', service: virusTotalService, icon: '🛡️' },
  { name: 'OpenCTI', service: new OpenCTIService(), icon: '🎯' },
  { name: 'AlienVault OTX', service: otxService, icon: '👽' },
  { name: 'GreyNoise', service: greynoiseService, icon: '🔊' },
  { name: 'Shodan', service: shodanService, icon: '🔍' },
  { name: 'IPInfo', service: ipinfoService, icon: '🌍' },
  { name: 'WhoisXML API', service: whoisxmlService, icon: '📋' },
  { name: 'Vulners', service: vulnersService, icon: '🔓' },
  { name: 'Abuse.ch', service: abusechService, icon: '☠️' },
  { name: 'Leak-Lookup', service: leak8Service, icon: '💧' }
];

let enabledCount = 0;
let disabledCount = 0;

console.log('═'.repeat(70));
console.log('  SERVICE                STATUS              DETAILS');
console.log('═'.repeat(70));

services.forEach(({ name, service, icon }) => {
  const status = service.getStatus ? service.getStatus() : service.isConfigured ? { enabled: service.isConfigured() } : { enabled: false };

  const isEnabled = status.enabled || status.configured;
  const statusText = isEnabled ? '✅ ENABLED ' : '❌ DISABLED';
  const statusColor = isEnabled ? '\x1b[32m' : '\x1b[31m';
  const resetColor = '\x1b[0m';

  if (isEnabled) {
    enabledCount++;
  } else {
    disabledCount++;
  }

  const padding = ' '.repeat(Math.max(0, 20 - name.length));
  console.log(`${icon} ${name}${padding}${statusColor}${statusText}${resetColor}     ${status.note || ''}`);
});

console.log('═'.repeat(70));
console.log(`\n📊 SUMMARY: ${enabledCount}/${services.length} services enabled (${disabledCount} disabled)\n`);

if (enabledCount === services.length) {
  console.log('🎉 \x1b[32mALL API SERVICES ARE ENABLED!\x1b[0m ✨\n');
} else if (enabledCount >= 8) {
  console.log('✅ \x1b[33mMost services enabled - platform operational\x1b[0m\n');
} else {
  console.log('⚠️  \x1b[31mSeveral services disabled - check API keys\x1b[0m\n');
}

console.log('═'.repeat(70));
console.log('\n💡 TIP: Services marked as DISABLED need API keys configured in .env\n');

process.exit(0);
