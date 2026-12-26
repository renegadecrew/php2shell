import { readFileSync } from 'node:fs';

const ADVISORY_DATA = JSON.parse(readFileSync(new URL('./advisories.json', import.meta.url), 'utf8'));
const FIXED_RELEASES = ADVISORY_DATA.fixedReleases;
const CVES = ADVISORY_DATA.cves;

function extractBodyPhpVersion(body) {
  if (!body) return null;
  // Require phpinfo() markup structure so ordinary prose mentioning "PHP Version X.Y.Z" does not false-positive.
  const structuredMatch = body.match(
    /<h[1-6][^>]*>\s*PHP\s+Version\s+(\d+\.\d+\.\d+)\b([-+][a-z0-9.~+_-]+)?|<td[^>]*>\s*PHP\s+Version\s*<\/td>\s*<td[^>]*>\s*(\d+\.\d+\.\d+)\b([-+][a-z0-9.~+_-]+)?/i
  );
  if (structuredMatch) {
    return {
      version: structuredMatch[1] || structuredMatch[3],
      vendorSuffix: structuredMatch[2] || structuredMatch[4] || null
    };
  }
  const textMatch = body.match(/(?:^|\n)\s*PHP Version\s*=>\s*(\d+\.\d+\.\d+)\b([-+][a-z0-9.~+_-]+)?/i);
  if (textMatch && /(?:^|\n)\s*phpinfo\(\)/i.test(body)) {
    return { version: textMatch[1], vendorSuffix: textMatch[2] || null };
  }
  const looksLikePhpInfo = /phpinfo\s*\(\)|module_Core|<title>\s*phpinfo\s*\(\)\s*<\/title>/i.test(body);
  if (!looksLikePhpInfo) return null;
  const fallbackMatch = body.match(/PHP\s+Version(?:(?:\s|<[^>]*>)){0,24}(\d+\.\d+\.\d+)\b([-+][a-z0-9.~+_-]+)?/i);
  if (!fallbackMatch) return null;
  return { version: fallbackMatch[1], vendorSuffix: fallbackMatch[2] || null };
}

function classifyVersion(version, { versionSource = null, vendorSuffix = null } = {}) {
  if (!version) return { version: null, versionSource: null, assessment: 'Version not disclosed' };

  const parts = version.split('.').map(Number);
  const branch = `${parts[0]}.${parts[1]}`;

  if (FIXED_RELEASES[branch]) {
    const [fixedMajor, fixedMinor, fixedPatch] = FIXED_RELEASES[branch].split('.').map(Number);
    const isOlder = parts[0] < fixedMajor ||
      (parts[0] === fixedMajor && parts[1] < fixedMinor) ||
      (parts[0] === fixedMajor && parts[1] === fixedMinor && parts[2] < fixedPatch);
    return {
      version,
      versionSource,
      ...(vendorSuffix ? { vendorSuffix } : {}),
      affectedCandidate: isOlder,
      assessment: isOlder
        ? (vendorSuffix ? 'Below fixed release (warning; vendor suffix present)' : 'Below fixed release (warning)')
        : 'At/above fixed release'
    };
  }
  if (parts[0] < 8 || (parts[0] === 8 && parts[1] <= 1)) {
    return {
      version,
      versionSource,
      ...(vendorSuffix ? { vendorSuffix } : {}),
      affectedCandidate: true,
      assessment: 'Legacy branch; vendor backport unknown'
    };
  }
  // PHP 8.6.0 shipped after the 21 Oct 2026 fix and includes CVE-2026-109618 / CVE-2026-109619.
  if (parts[0] > 8 || (parts[0] === 8 && parts[1] >= 6)) {
    return {
      version,
      versionSource,
      ...(vendorSuffix ? { vendorSuffix } : {}),
      affectedCandidate: false,
      assessment: 'At/above fixed release'
    };
  }
  return {
    version,
    versionSource,
    ...(vendorSuffix ? { vendorSuffix } : {}),
    affectedCandidate: false,
    assessment: 'Verify vendor package status'
  };
}

function classifyPhp(headers, body = '') {
  const exposed = `${headers['x-powered-by'] || ''} ${headers.server || ''}`;
  const headerMatch = exposed.match(/\bPHP(?:\s*\/\s*|\s+)(\d+\.\d+\.\d+)\b([-+][a-z0-9.~+_-]+)?/i);
  const infoMatch = headerMatch ? null : extractBodyPhpVersion(body);
  const zendMatch = (headerMatch || infoMatch) ? null : body.match(/Zend Engine\s+v?4\.(\d+)\.(\d+)\b/i);

  const version = headerMatch?.[1] || infoMatch?.version || (zendMatch ? `8.${zendMatch[1]}.${zendMatch[2]}` : null);
  if (!version) return { version: null, versionSource: null, assessment: 'Version not disclosed' };

  const versionSource = headerMatch ? 'HTTP header' : infoMatch ? 'PHP response' : 'Zend Engine';
  const vendorSuffix = headerMatch?.[2] || infoMatch?.vendorSuffix || null;
  return classifyVersion(version, { versionSource, vendorSuffix });
}

function looksLikeStructuredPhpInfo(body) {
  if (!body) return false;
  const hasVersionMarkup = /<h[1-6][^>]*>\s*PHP\s+Version\s+\d+\.\d+\.\d+/i.test(body) ||
    /<td[^>]*>\s*PHP\s+Version\s*<\/td>\s*<td[^>]*>\s*\d+\.\d+\.\d+/i.test(body);
  const hasTextPhpInfo = /(?:^|\n)\s*phpinfo\(\)/i.test(body) && /(?:^|\n)\s*PHP Version\s*=>\s*\d+\.\d+\.\d+/i.test(body);
  const hasPhpInfoTitle = /phpinfo\s*\(\)|<title>\s*phpinfo\s*\(\)\s*<\/title>/i.test(body);
  const hasCoreModule = /<a\s+name=["']module_Core["']|module_Core/i.test(body);
  return hasVersionMarkup || hasTextPhpInfo || (hasPhpInfoTitle && hasCoreModule);
}

function hasCompleteCoreTable(body) {
  return /memory_limit/i.test(body) &&
    /max_execution_time/i.test(body) &&
    /post_max_size/i.test(body) &&
    /display_errors/i.test(body);
}

function inspectPhpInfoFix(body, truncated = false) {
  if (!looksLikeStructuredPhpInfo(body)) return null;
  if (/memory_hard_limit_percent/i.test(body)) return 'present';
  const hasCoreTable = /<a\s+name=["']module_Core["']|<h2[^>]*>\s*(?:<a[^>]*>)?\s*Core\s*<\/h2>|(?:^|\n)\s*Core\s*(?:\n|$)/i.test(body);
  return hasCoreTable && hasCompleteCoreTable(body) && !truncated ? 'absent' : null;
}

function hasPhpSignal(headers, body, detected) {
  return Boolean(
    detected?.version ||
    /PHPSESSID/i.test(headers['set-cookie'] || '') ||
    /\bPHP\s+(?:Fatal error|Warning|Notice|Deprecated|Parse error):/i.test(body)
  );
}

export {
  CVES,
  FIXED_RELEASES,
  classifyPhp,
  classifyVersion,
  extractBodyPhpVersion,
  hasPhpSignal,
  inspectPhpInfoFix,
  looksLikeStructuredPhpInfo
};
