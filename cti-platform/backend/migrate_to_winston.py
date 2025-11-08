#!/usr/bin/env python3
"""
Script to migrate console.log statements to Winston logger
Automatically adds logger import and replaces console.* calls
"""

import os
import re
import sys
from pathlib import Path
from collections import defaultdict

# Statistics
stats = defaultdict(int)
files_modified = []


def calculate_relative_path(file_path, src_root):
    """Calculate relative path from file to utils/logger.js"""
    file_dir = os.path.dirname(file_path)

    # Calculate relative path to src/utils/logger.js
    rel_path = os.path.relpath(os.path.join(src_root, 'utils', 'logger.js'), file_dir)

    # Convert to require format (use forward slashes, add ./)
    rel_path = rel_path.replace('\\', '/')
    if not rel_path.startswith('../'):
        rel_path = './' + rel_path

    # Remove .js extension for require
    rel_path = rel_path.replace('.js', '')

    return rel_path


def has_logger_import(content):
    """Check if file already imports logger"""
    patterns = [
        r"const\s+logger\s*=\s*require\s*\(\s*['\"].*logger['\"]",
        r"import\s+logger\s+from\s+['\"].*logger['\"]",
    ]

    for pattern in patterns:
        if re.search(pattern, content):
            return True
    return False


def add_logger_import(content, file_path, src_root):
    """Add logger import at the top of the file"""
    if has_logger_import(content):
        return content, False

    rel_path = calculate_relative_path(file_path, src_root)
    logger_import = f"const logger = require('{rel_path}');\n"

    # Find position to insert (after other requires)
    lines = content.split('\n')
    insert_pos = 0

    # Find last require statement
    for i, line in enumerate(lines):
        if re.match(r"^(const|var|let)\s+.*=\s*require\(", line.strip()):
            insert_pos = i + 1
        elif line.strip().startswith('//') or line.strip() == '':
            continue
        elif insert_pos > 0:
            break

    # If no requires found, insert at top after comments
    if insert_pos == 0:
        for i, line in enumerate(lines):
            if not line.strip().startswith('//') and line.strip() != '':
                insert_pos = i
                break

    lines.insert(insert_pos, logger_import)
    return '\n'.join(lines), True


def replace_console_calls(content):
    """Replace console.* calls with logger.*"""
    replacements = 0

    # Patterns to replace
    patterns = [
        (r'\bconsole\.log\b', 'logger.info'),
        (r'\bconsole\.error\b', 'logger.error'),
        (r'\bconsole\.warn\b', 'logger.warn'),
        (r'\bconsole\.debug\b', 'logger.debug'),
        (r'\bconsole\.info\b', 'logger.info'),
    ]

    for old_pattern, new_replacement in patterns:
        matches = re.findall(old_pattern, content)
        replacements += len(matches)
        content = re.sub(old_pattern, new_replacement, content)
        stats[new_replacement] += len(matches)

    return content, replacements


def should_process_file(file_path):
    """Check if file should be processed"""
    # Skip node_modules, test files in some cases, backup files
    skip_patterns = [
        'node_modules',
        '.backup',
        '.bak',
        'migrate_to_winston.py'
    ]

    path_str = str(file_path)
    for pattern in skip_patterns:
        if pattern in path_str:
            return False

    return file_path.suffix == '.js'


def process_file(file_path, src_root):
    """Process a single file"""
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            content = f.read()

        original_content = content

        # Replace console calls
        content, replacements = replace_console_calls(content)

        if replacements > 0:
            # Add logger import
            content, import_added = add_logger_import(content, file_path, src_root)

            # Write back
            with open(file_path, 'w', encoding='utf-8') as f:
                f.write(content)

            files_modified.append(str(file_path))
            stats['total_replacements'] += replacements
            stats['files_modified'] += 1

            return True, replacements

        return False, 0

    except Exception as e:
        print(f"Error processing {file_path}: {e}", file=sys.stderr)
        return False, 0


def process_directory(directory):
    """Process all JS files in directory recursively"""
    src_root = os.path.join(directory, 'src')

    for root, dirs, files in os.walk(directory):
        # Skip node_modules
        if 'node_modules' in dirs:
            dirs.remove('node_modules')

        for file in files:
            file_path = Path(os.path.join(root, file))

            if should_process_file(file_path):
                modified, count = process_file(file_path, src_root)
                if modified:
                    rel_path = os.path.relpath(file_path, directory)
                    print(f"✓ {rel_path}: {count} replacements")


def print_statistics():
    """Print migration statistics"""
    print("\n" + "=" * 70)
    print("WINSTON MIGRATION STATISTICS")
    print("=" * 70)
    print(f"\nTotal files modified: {stats['files_modified']}")
    print(f"Total replacements: {stats['total_replacements']}")
    print(f"\nBreakdown by log level:")
    print(f"  - logger.info:  {stats.get('logger.info', 0)}")
    print(f"  - logger.error: {stats.get('logger.error', 0)}")
    print(f"  - logger.warn:  {stats.get('logger.warn', 0)}")
    print(f"  - logger.debug: {stats.get('logger.debug', 0)}")

    if files_modified:
        print(f"\nFiles modified ({len(files_modified)}):")

        # Group by directory
        by_dir = defaultdict(list)
        for f in files_modified:
            dir_name = os.path.dirname(f)
            by_dir[dir_name].append(os.path.basename(f))

        for dir_name in sorted(by_dir.keys()):
            print(f"\n  {dir_name}/:")
            for file_name in sorted(by_dir[dir_name]):
                print(f"    - {file_name}")

    print("\n" + "=" * 70)


def main():
    if len(sys.argv) > 1:
        backend_dir = sys.argv[1]
    else:
        backend_dir = os.path.dirname(os.path.abspath(__file__))

    print(f"Starting Winston migration in: {backend_dir}")
    print("=" * 70)

    process_directory(backend_dir)
    print_statistics()

    print("\n✓ Migration complete!")
    print("\nNext steps:")
    print("  1. Review the changes")
    print("  2. Add LOG_LEVEL to .env file")
    print("  3. Test the application")
    print("  4. Commit the changes")


if __name__ == '__main__':
    main()
