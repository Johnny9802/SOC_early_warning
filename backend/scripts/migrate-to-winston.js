#!/usr/bin/env node

/**
 * Console.log to Winston Migration Script
 *
 * This script automatically migrates console.log/error/warn/debug statements
 * to Winston logger throughout the codebase.
 *
 * Usage: node scripts/migrate-to-winston.js [--dry-run]
 */

const fs = require('fs');
const path = require('path');
const glob = require('glob');

// Configuration
const DRY_RUN = process.argv.includes('--dry-run');
const SRC_DIR = path.join(__dirname, '../src');

// Files to exclude from migration
const EXCLUDE_FILES = [
  '**/node_modules/**',
  '**/__tests__/**',
  '**/test/**',
  '**/*.test.js',
  '**/*.spec.js',
  '**/validateEnv.js', // Keep console for bootstrap phase
  '**/logger.js' // Don't modify the logger itself
];

// Statistics
const stats = {
  filesScanned: 0,
  filesModified: 0,
  consoleLog: 0,
  consoleError: 0,
  consoleWarn: 0,
  consoleDebug: 0,
  loggerImportsAdded: 0
};

/**
 * Check if file should be excluded
 */
function shouldExclude(filePath) {
  return EXCLUDE_FILES.some(pattern => {
    const globPattern = pattern.replace(/\*\*/g, '**/*');
    return filePath.includes(pattern.replace(/\*/g, ''));
  });
}

/**
 * Check if file already has logger import
 */
function hasLoggerImport(content) {
  return (
    content.includes("require('../utils/logger')") ||
    content.includes("require('./utils/logger')") ||
    content.includes("require('../../utils/logger')") ||
    content.includes("require('../../../utils/logger')") ||
    content.includes('const logger = require')
  );
}

/**
 * Get relative logger import path based on file location
 */
function getLoggerImportPath(filePath) {
  const relativePath = path.relative(path.dirname(filePath), path.join(SRC_DIR, 'utils'));
  const importPath = path.join(relativePath, 'logger').replace(/\\/g, '/');

  // Ensure it starts with ./
  return importPath.startsWith('.') ? importPath : `./${importPath}`;
}

/**
 * Add logger import to file
 */
function addLoggerImport(content, filePath) {
  const lines = content.split('\n');

  // Find the best position to insert logger import
  let insertIndex = 0;

  // Try to find the first require() statement
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].includes('require(')) {
      insertIndex = i;
      break;
    }
  }

  // If no require found, insert after any comments at the top
  if (insertIndex === 0) {
    for (let i = 0; i < lines.length; i++) {
      if (!lines[i].trim().startsWith('//') && !lines[i].trim().startsWith('/*') && !lines[i].trim().startsWith('*') && lines[i].trim() !== '') {
        insertIndex = i;
        break;
      }
    }
  }

  // Create logger import statement
  const loggerImport = `const logger = require('${getLoggerImportPath(filePath)}');`;

  // Insert logger import
  lines.splice(insertIndex, 0, loggerImport);

  stats.loggerImportsAdded++;

  return lines.join('\n');
}

/**
 * Migrate console statements to logger
 */
function migrateConsoleStatements(content) {
  let modified = content;
  let changesMade = false;

  // Replace console.log with logger.info
  const logMatches = modified.match(/console\.log\(/g);
  if (logMatches) {
    stats.consoleLog += logMatches.length;
    modified = modified.replace(/console\.log\(/g, 'logger.info(');
    changesMade = true;
  }

  // Replace console.error with logger.error
  const errorMatches = modified.match(/console\.error\(/g);
  if (errorMatches) {
    stats.consoleError += errorMatches.length;
    modified = modified.replace(/console\.error\(/g, 'logger.error(');
    changesMade = true;
  }

  // Replace console.warn with logger.warn
  const warnMatches = modified.match(/console\.warn\(/g);
  if (warnMatches) {
    stats.consoleWarn += warnMatches.length;
    modified = modified.replace(/console\.warn\(/g, 'logger.warn(');
    changesMade = true;
  }

  // Replace console.debug with logger.debug
  const debugMatches = modified.match(/console\.debug\(/g);
  if (debugMatches) {
    stats.consoleDebug += debugMatches.length;
    modified = modified.replace(/console\.debug\(/g, 'logger.debug(');
    changesMade = true;
  }

  return { content: modified, changesMade };
}

/**
 * Process a single file
 */
function processFile(filePath) {
  stats.filesScanned++;

  // Read file content
  let content = fs.readFileSync(filePath, 'utf8');
  const originalContent = content;

  // Check if file has any console statements
  const hasConsoleStatements = /console\.(log|error|warn|debug)\(/.test(content);

  if (!hasConsoleStatements) {
    return; // Nothing to do
  }

  // Migrate console statements
  const { content: migratedContent, changesMade } = migrateConsoleStatements(content);

  if (!changesMade) {
    return; // No changes
  }

  content = migratedContent;

  // Add logger import if not present
  if (!hasLoggerImport(content)) {
    content = addLoggerImport(content, filePath);
  }

  // Write changes if not dry run
  if (!DRY_RUN) {
    fs.writeFileSync(filePath, content, 'utf8');
  }

  stats.filesModified++;

  console.log(`${DRY_RUN ? '[DRY RUN] ' : ''}✓ Migrated: ${path.relative(SRC_DIR, filePath)}`);
}

/**
 * Main migration function
 */
function migrate() {
  console.log('\n=== Console.log to Winston Migration ===\n');

  if (DRY_RUN) {
    console.log('🔍 DRY RUN MODE - No files will be modified\n');
  }

  // Find all JavaScript files
  const files = glob.sync('**/*.js', {
    cwd: SRC_DIR,
    absolute: true,
    ignore: EXCLUDE_FILES
  });

  console.log(`Found ${files.length} JavaScript files to scan\n`);

  // Process each file
  files.forEach(file => {
    if (!shouldExclude(file)) {
      try {
        processFile(file);
      } catch (error) {
        console.error(`❌ Error processing ${file}:`, error.message);
      }
    }
  });

  // Print statistics
  console.log('\n=== Migration Statistics ===\n');
  console.log(`Files scanned:       ${stats.filesScanned}`);
  console.log(`Files modified:      ${stats.filesModified}`);
  console.log(`Logger imports added: ${stats.loggerImportsAdded}`);
  console.log('\nReplacements:');
  console.log(`  console.log   → logger.info:  ${stats.consoleLog}`);
  console.log(`  console.error → logger.error: ${stats.consoleError}`);
  console.log(`  console.warn  → logger.warn:  ${stats.consoleWarn}`);
  console.log(`  console.debug → logger.debug: ${stats.consoleDebug}`);
  console.log(`  TOTAL:                        ${stats.consoleLog + stats.consoleError + stats.consoleWarn + stats.consoleDebug}\n`);

  if (DRY_RUN) {
    console.log('✨ Dry run complete. Run without --dry-run to apply changes.\n');
  } else {
    console.log('✅ Migration complete!\n');
    console.log('Next steps:');
    console.log('1. Review the changes: git diff');
    console.log('2. Test the application: npm test');
    console.log('3. Run linter: npm run lint');
    console.log('4. Verify no console.* remain: grep -r "console\\." src --exclude-dir=__tests__\n');
  }
}

// Run migration
try {
  migrate();
} catch (error) {
  console.error('\n❌ Migration failed:', error.message);
  console.error(error.stack);
  process.exit(1);
}
