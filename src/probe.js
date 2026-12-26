import { randomBytes } from 'node:crypto';
import { lookup as dnsLookup } from 'node:dns/promises';
import { CVES, classifyPhp, classifyVersion, extractBodyPhpVersion, hasPhpSignal, inspectPhpInfoFix } from './classifier.js';
import { cleanHost, parseCrt, parseShodan, randomSample } from './discovery.js';
import { abortError, isPublicAddress, requestCachedJson, requestHostPinned } from './network.js';

const SAMPLE_BATCH_SIZE = 30;
const MAX_SAMPLE_BATCHES = 3;
const MAX_PROBE_ADDRESSES = 2;
const MAX_SAME_SITE_REDIRECTS = 8;
const PHPINFO_PATHS = ['/', '/phpinfo.php', '/info.php'];
const PHPINFO_BYTES = 2_097_152;

function wwwEquivalent(left, right) {
  const a = String(left || '').toLowerCase();
  const b = String(right || '').toLowerCase();
  if (!a || !b) return false;
  return a === b || a === `www.${b}` || b === `www.${a}`;
}

function sameSiteRedirect(hostname, location, basePath) {
  if (!location) return null;
  try {
    const url = new URL(location, `https://${hostname}${basePath}`);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    if (!wwwEquivalent(hostname, url.hostname)) return null;
    if (url.username || url.password) return null;
    if (url.port && url.port !== '80' && url.port !== '443') return null;
    return {
      hostname: url.hostname.toLowerCase(),
      path: `${url.pathname || '/'}${url.search || ''}`,
      protocol: url.protocol === 'http:' ? 'http:' : 'https:'
    };
  } catch {
    return null;
  }
}

function preferPhp(current, next) {
  if (!next?.version) return current;
  if (!current?.version) return next;
  if (current.versionSource !== 'PHP response' && next.versionSource === 'PHP response') return next;
  return current;
}

function directoryPrefix(landedPath) {
  if (!landedPath || landedPath === '/') return '/';
  const pathOnly = String(landedPath).split('?')[0] || '/';
  if (pathOnly.endsWith('/')) return pathOnly;
  const slash = pathOnly.lastIndexOf('/');
  return slash <= 0 ? '/' : pathOnly.slice(0, slash + 1);
}

function phpInfoPathsFor(landedPath) {
  const paths = [];
  const add = (value) => {
    if (value && !paths.includes(value)) paths.push(value);
  };
  add(landedPath || '/');
  add('/');
  const dir = directoryPrefix(landedPath);
  if (dir !== '/') {
    add(`${dir}phpinfo.php`);
    add(`${dir}info.php`);
  }
  for (const probePath of PHPINFO_PATHS) add(probePath);
  return paths;
}

function makeEvidence(requestPath, result, detected, present, tlsError = null) {
  const body = result.body || '';
  return {
    path: requestPath,
    status: result.status,
    protocol: result.protocol,
    ...(result.location ? { location: result.location } : {}),
    ...(tlsError ? { tlsError } : {}),
    phpPresent: present,
    phpVersion: detected.version || null,
    versionSource: detected.versionSource || null,
    phpInfoVersion: extractBodyPhpVersion(body)?.version || null,
    php2ShellFix: inspectPhpInfoFix(body, result.truncated),
    truncated: Boolean(result.truncated)
  };
}

function applyVerification(check) {
  const warning = check.warning === true && Boolean(check.warningVersion);
  check.verifiedCandidate = false;
  check.affectedCandidate = false;

  if (check.php2ShellFix === 'present') {
    check.verification = 'patched';
    check.verificationReason = 'Complete phpinfo exposes memory_hard_limit_percent.';
    check.assessment = 'PHP2Shell fix marker found in phpinfo';
    return check;
  }

  const phpInfoEvidence = (check.evidence || []).find((entry) => entry.phpInfoVersion && entry.php2ShellFix);
  const phpInfoVersion = phpInfoEvidence?.phpInfoVersion || null;
  const phpInfoClass = phpInfoVersion ? classifyVersion(phpInfoVersion, { versionSource: 'PHP response' }) : null;
  const versionsAgree = !warning || !phpInfoVersion || phpInfoVersion === check.warningVersion;
  const lastStatus = [...(check.evidence || [])].reverse().find((entry) => Number.isInteger(entry.status))?.status;
  const redirectIncomplete = Number.isInteger(lastStatus) && lastStatus >= 300 && lastStatus < 400;

  if (
    check.php2ShellFix === 'absent' &&
    phpInfoVersion &&
    phpInfoClass?.affectedCandidate === true &&
    versionsAgree &&
    phpInfoEvidence &&
    phpInfoEvidence.truncated !== true
  ) {
    check.verification = 'passed';
    check.verifiedCandidate = true;
    check.affectedCandidate = true;
    check.warning = true;
    check.warningVersion = check.warningVersion || phpInfoVersion;
    check.phpVersion = phpInfoVersion;
    check.phpVersionSource = 'PHP response';
    check.endpoint = phpInfoEvidence.path;
    check.assessment = 'Verified candidate: complete phpinfo lacks memory_hard_limit_percent';
    check.verificationReason = warning
      ? `Warning ${check.warningVersion} matched phpinfo ${phpInfoVersion}; fix marker absent.`
      : `phpinfo ${phpInfoVersion} is below the fixed release; fix marker absent.`;
    return check;
  }

  if (!warning) {
    check.verification = phpInfoVersion || check.php2ShellFix ? 'failed' : 'skipped';
    check.verificationReason = check.phpVersion
      ? 'Disclosed version is not below the fixed release.'
      : phpInfoVersion
        ? `phpinfo version ${phpInfoVersion} is not below the fixed release.`
        : 'No affected version was disclosed, so verification was not required.';
    return check;
  }

  check.verification = 'failed';
  if (redirectIncomplete && !phpInfoVersion) {
    check.verificationReason = 'Warning issued, but the same-site redirect chain did not reach a final page with phpinfo.';
    check.assessment = 'Potentially vulnerable; redirect chain incomplete';
  } else if (!phpInfoVersion) {
    check.verificationReason = 'Potentially vulnerable: affected version disclosed, but phpinfo did not confirm the missing fix marker.';
    check.assessment = 'Potentially vulnerable; phpinfo not confirmed';
  } else if (!versionsAgree) {
    check.verificationReason = `Warning version ${check.warningVersion} does not match phpinfo version ${phpInfoVersion}.`;
    check.assessment = 'Warning not verified; version mismatch';
  } else if (phpInfoClass?.affectedCandidate !== true) {
    check.verificationReason = `phpinfo version ${phpInfoVersion} is not below the fixed release.`;
    check.assessment = 'Warning not verified; phpinfo version is not affected';
  } else if (check.php2ShellFix !== 'absent') {
    check.verificationReason = 'phpinfo was incomplete or truncated, so the fix marker could not be confirmed absent.';
    check.assessment = 'Warning not verified; incomplete phpinfo';
  } else {
    check.verificationReason = 'Verification did not meet the candidate requirements.';
    check.assessment = 'Warning not verified; not a candidate';
  }
  return check;
}

async function fetchRootWithFallback(hostname, addresses, requestFn, signal) {
  let lastError;
  const candidates = addresses.slice(0, MAX_PROBE_ADDRESSES);
  for (let index = 0; index < candidates.length; index += 1) {
    const entry = candidates[index];
    if (signal?.aborted) throw abortError('Scan aborted.');
    let timedOut = false;
    let tlsError = null;
    try {
      const response = await requestFn('https:', hostname, entry.address, entry.family, '/', 8192, 443, signal);
      return { response, protocol: 'https:', targetAddress: entry, tlsError: null };
    } catch (httpsError) {
      if (signal?.aborted || httpsError?.name === 'AbortError') throw httpsError;
      tlsError = httpsError?.message || 'HTTPS failed';
      timedOut ||= /timeout/i.test(tlsError);
      lastError = httpsError;
    }
    try {
      const response = await requestFn('http:', hostname, entry.address, entry.family, '/', 8192, 80, signal);
      return { response, protocol: 'http:', targetAddress: entry, tlsError };
    } catch (httpError) {
      if (signal?.aborted || httpError?.name === 'AbortError') throw httpError;
      timedOut ||= /timeout/i.test(httpError?.message || '');
      lastError = httpError;
    }
    const next = candidates[index + 1];
    if (timedOut && next && next.family === entry.family) break;
  }
  throw lastError || new Error('No HTTP response.');
}

async function fetchProbePath({
  protocol,
  hostname,
  targetAddress,
  requestFn,
  probePath,
  maxBytes,
  signal
}) {
  const defaultPort = protocol === 'https:' ? 443 : 80;
  return requestFn(
    protocol,
    hostname,
    targetAddress.address,
    targetAddress.family,
    probePath,
    maxBytes,
    defaultPort,
    signal
  );
}

async function resolvePublicTarget(hostname, dnsLookupFn) {
  const addresses = await dnsLookupFn(hostname, { all: true, verbatim: true });
  if (!addresses.length || addresses.some(({ address }) => !isPublicAddress(address))) return null;
  return addresses[0];
}

async function followSameSiteRedirects({
  hostname,
  protocol,
  targetAddress,
  response,
  path,
  maxBytes,
  requestFn,
  dnsLookupFn,
  signal
}) {
  let currentHostname = hostname;
  let currentProtocol = protocol;
  let currentAddress = targetAddress;
  let currentPath = path;
  let currentResponse = response;
  for (let hop = 0; hop < MAX_SAME_SITE_REDIRECTS; hop += 1) {
    if (signal?.aborted) throw abortError('Scan aborted.');
    if (!(currentResponse.status >= 300 && currentResponse.status < 400 && currentResponse.location)) break;
    const next = sameSiteRedirect(currentHostname, currentResponse.location, currentPath);
    if (!next) break;
    if (next.hostname === currentHostname.toLowerCase() && next.path === currentPath && next.protocol === currentProtocol) break;
    let nextAddress = currentAddress;
    if (next.hostname !== currentHostname.toLowerCase()) {
      nextAddress = await resolvePublicTarget(next.hostname, dnsLookupFn);
      if (!nextAddress) break;
    }
    currentHostname = next.hostname;
    currentProtocol = next.protocol;
    currentAddress = nextAddress;
    currentPath = next.path;
    currentResponse = await fetchProbePath({
      protocol: currentProtocol,
      hostname: currentHostname,
      targetAddress: currentAddress,
      requestFn,
      probePath: currentPath,
      maxBytes,
      signal
    });
  }
  return {
    hostname: currentHostname,
    protocol: currentProtocol,
    targetAddress: currentAddress,
    path: currentPath,
    response: currentResponse
  };
}

async function fetchVerificationPath({
  protocol,
  hostname,
  targetAddress,
  requestFn,
  dnsLookupFn,
  probePath,
  signal
}) {
  const response = await fetchProbePath({
    protocol,
    hostname,
    targetAddress,
    requestFn,
    probePath,
    maxBytes: PHPINFO_BYTES,
    signal
  });
  return followSameSiteRedirects({
    hostname,
    protocol,
    targetAddress,
    response,
    path: probePath,
    maxBytes: PHPINFO_BYTES,
    requestFn,
    dnsLookupFn,
    signal
  });
}

async function probeHost(hostname, {
  deep = false,
  signal = undefined,
  dnsLookupFn = dnsLookup,
  requestFn = requestHostPinned,
  onPhase = () => {}
} = {}) {
  try {
    if (signal?.aborted) throw abortError('Scan aborted.');
    onPhase({ hostname, hostPhase: 'warning' });
    const addresses = await dnsLookupFn(hostname, { all: true, verbatim: true });
    if (!addresses.length || addresses.some(({ address }) => !isPublicAddress(address))) {
      return applyVerification({
        status: null,
        error: 'DNS failure or non-public address.',
        phpVersion: null,
        assessment: 'Not checked',
        warning: false,
        evidence: []
      });
    }

    const initial = await fetchRootWithFallback(hostname, addresses, requestFn, signal);
    const followedRoot = await followSameSiteRedirects({
      hostname,
      protocol: initial.protocol,
      targetAddress: initial.targetAddress,
      response: initial.response,
      path: '/',
      maxBytes: 8192,
      requestFn,
      dnsLookupFn,
      signal
    });
    const response = followedRoot.response;
    const protocol = followedRoot.protocol;
    const targetAddress = followedRoot.targetAddress;
    const activeHostname = followedRoot.hostname;
    const tlsError = initial.tlsError;

    const initialPhp = classifyPhp(initial.response.headers, initial.response.body);
    const landedPhp = classifyPhp(response.headers, response.body);
    let php = preferPhp(landedPhp, initialPhp);
    let phpPresence = hasPhpSignal(initial.response.headers, initial.response.body, initialPhp)
      || hasPhpSignal(response.headers, response.body, landedPhp);
    const evidence = [];
    if (followedRoot.hostname !== hostname.toLowerCase() || followedRoot.path !== '/' || initial.response !== response) {
      const initialPresence = hasPhpSignal(initial.response.headers, initial.response.body, initialPhp);
      evidence.push(makeEvidence('/', initial.response, initialPhp, initialPresence, tlsError));
    }
    const rootEvidence = makeEvidence(followedRoot.path, response, landedPhp, hasPhpSignal(response.headers, response.body, landedPhp), tlsError);
    evidence.push(rootEvidence);
    let phpEvidence = phpPresence ? (rootEvidence.phpPresent ? rootEvidence : evidence[0]) : null;
    let versionEvidence = landedPhp.version ? rootEvidence : (initialPhp.version ? evidence[0] : null);

    if (rootEvidence.php2ShellFix) {
      php.php2ShellFix = rootEvidence.php2ShellFix;
      php.php2ShellFixPath = followedRoot.path;
    }

    // Warning phase: disclose a version from '/' or a random .php path when the root hid it.
    if (!php.version) {
      const randomPath = `/${randomBytes(8).toString('hex')}.php`;
      try {
        const probe = await fetchProbePath({
          protocol,
          hostname: activeHostname,
          targetAddress,
          requestFn,
          probePath: randomPath,
          maxBytes: 8192,
          signal
        });
        const probePhp = classifyPhp(probe.headers, probe.body);
        const probePresent = hasPhpSignal(probe.headers, probe.body, probePhp);
        const probeEvidence = makeEvidence(randomPath, probe, probePhp, probePresent);
        evidence.push(probeEvidence);
        if (probePhp.version) {
          php = preferPhp(probePhp, php);
          versionEvidence = probeEvidence;
        }
        if (probeEvidence.php2ShellFix) {
          php.php2ShellFix = probeEvidence.php2ShellFix;
          php.php2ShellFixPath = randomPath;
        }
        if (probePresent && !phpEvidence) phpEvidence = probeEvidence;
        phpPresence ||= probePresent;
      } catch (probeError) {
        if (signal?.aborted || probeError?.name === 'AbortError') throw probeError;
      }
    }

    const warning = php.affectedCandidate === true && Boolean(php.version);
    const warningVersion = warning ? php.version : null;
    const needsPhpInfo = warning || phpPresence || deep;
    const alreadyVerifiedShape = php.php2ShellFix === 'present' || (warning && php.php2ShellFix === 'absent' && rootEvidence.phpInfoVersion);
    const verificationPaths = phpInfoPathsFor(followedRoot.path);

    // Verification phase: re-read the landed page with a phpinfo-sized cap, then phpinfo paths
    // at the site root and under the landed directory. Follow same-site redirects.
    if (needsPhpInfo && !alreadyVerifiedShape) {
      onPhase({ hostname, hostPhase: 'verification' });
      for (const probePath of verificationPaths) {
        if (signal?.aborted) throw abortError('Scan aborted.');
        try {
          const followed = await fetchVerificationPath({
            protocol,
            hostname: activeHostname,
            targetAddress,
            requestFn,
            dnsLookupFn,
            probePath,
            signal
          });
          const probe = followed.response;
          const evidencePath = followed.path;
          const probePhp = classifyPhp(probe.headers, probe.body);
          const probePresent = hasPhpSignal(probe.headers, probe.body, probePhp);
          const probeEvidence = makeEvidence(evidencePath, probe, probePhp, probePresent);
          evidence.push(probeEvidence);
          if (probeEvidence.phpInfoVersion) {
            php = {
              ...php,
              ...classifyVersion(probeEvidence.phpInfoVersion, {
                versionSource: 'PHP response',
                vendorSuffix: extractBodyPhpVersion(probe.body || '')?.vendorSuffix || php.vendorSuffix || null
              })
            };
            versionEvidence = probeEvidence;
          }
          if (probeEvidence.php2ShellFix) {
            php.php2ShellFix = probeEvidence.php2ShellFix;
            php.php2ShellFixPath = evidencePath;
          }
          if (probePresent && !phpEvidence) phpEvidence = probeEvidence;
          phpPresence ||= probePresent;
          if (probeEvidence.php2ShellFix) break;
        } catch (probeError) {
          if (signal?.aborted || probeError?.name === 'AbortError') throw probeError;
        }
      }
    }

    return applyVerification({
      status: response.status,
      protocol: response.protocol,
      ...(response.location ? { location: response.location } : {}),
      ...(tlsError ? { tlsError } : {}),
      phpVersion: php.version,
      phpVersionSource: php.versionSource || null,
      ...(php.vendorSuffix ? { vendorSuffix: php.vendorSuffix } : {}),
      phpPresent: phpPresence,
      warning,
      warningVersion,
      assessment: php.assessment,
      php2ShellFix: php.php2ShellFix || null,
      php2ShellFixPath: php.php2ShellFixPath || null,
      endpoint: versionEvidence?.path || phpEvidence?.path || '/',
      versionEvidence: versionEvidence ? {
        path: versionEvidence.path,
        protocol: versionEvidence.protocol,
        status: versionEvidence.status,
        source: versionEvidence.versionSource
      } : null,
      evidence
    });
  } catch (error) {
    if (error?.name === 'AbortError') throw error;
    return applyVerification({
      status: null,
      error: error.message || 'No HTTPS response.',
      phpVersion: null,
      assessment: 'Not checked',
      warning: false,
      evidence: []
    });
  }
}

async function probeHosts(selected, onHostComplete = () => {}, probe = probeHost, targetHostname = null, signal = undefined, onPhase = () => {}) {
  const results = new Map();
  let completed = 0;
  try {
    // Sequential host loop: warning, then verification, then the next host.
    for (const item of selected) {
      if (signal?.aborted) throw abortError('Scan aborted.');
      const hostname = typeof item === 'string' ? item : item.hostname;
      onPhase({ hostname, hostPhase: 'warning' });
      const check = await probe(hostname, {
        deep: hostname === targetHostname,
        signal,
        onPhase
      });
      results.set(hostname, check);
      completed += 1;
      onHostComplete(completed, selected.length, hostname, check);
    }
    return { results, checked: results.size, aborted: false };
  } catch (error) {
    if (error?.name === 'AbortError') {
      return { results, checked: results.size, aborted: true };
    }
    throw error;
  }
}

function buildTargetAssessment(scopeType, apex, shouldProbe, targetCheck) {
  if (scopeType !== 'registrable') return null;
  if (!shouldProbe) {
    return { hostname: apex, verdict: 'not_checked', label: 'Not checked', message: 'Active HTTP checks are disabled.' };
  }
  if (!targetCheck || !Number.isInteger(targetCheck.status)) {
    return {
      hostname: apex,
      verdict: 'unreachable',
      label: 'No HTTP response',
      httpStatus: targetCheck?.status ?? null,
      phpVersion: targetCheck?.phpVersion ?? null,
      message: targetCheck?.error || 'The exact domain could not be reached.'
    };
  }
  if (targetCheck.php2ShellFix === 'present' || targetCheck.verification === 'patched') {
    return {
      hostname: apex,
      verdict: 'confirmed_patched',
      label: 'PHP2Shell patch detected',
      httpStatus: targetCheck.status,
      phpVersion: targetCheck.phpVersion,
      versionSource: targetCheck.phpVersionSource,
      assessment: targetCheck.assessment,
      endpoint: targetCheck.php2ShellFixPath,
      evidence: 'memory_hard_limit_percent is present in exposed phpinfo output'
    };
  }
  if (targetCheck.verifiedCandidate === true) {
    return {
      hostname: apex,
      verdict: 'verified_exposed',
      label: 'Verified candidate',
      httpStatus: targetCheck.status,
      phpVersion: targetCheck.phpVersion,
      versionSource: targetCheck.phpVersionSource,
      assessment: targetCheck.assessment,
      endpoint: targetCheck.php2ShellFixPath || targetCheck.endpoint,
      evidence: targetCheck.verificationReason
    };
  }
  if (targetCheck.warning === true) {
    return {
      hostname: apex,
      verdict: 'warning_unverified',
      label: 'Warning not verified',
      httpStatus: targetCheck.status,
      phpVersion: targetCheck.warningVersion || targetCheck.phpVersion,
      versionSource: targetCheck.phpVersionSource,
      assessment: targetCheck.assessment,
      endpoint: targetCheck.endpoint,
      evidence: targetCheck.verificationReason
    };
  }
  if (targetCheck.assessment === 'At/above fixed release') {
    return {
      hostname: apex,
      verdict: 'fixed_release',
      label: 'At/above fixed release',
      httpStatus: targetCheck.status,
      phpVersion: targetCheck.phpVersion,
      versionSource: targetCheck.phpVersionSource,
      assessment: targetCheck.assessment,
      endpoint: targetCheck.endpoint
    };
  }
  return {
    hostname: apex,
    verdict: 'unknown',
    label: targetCheck.phpVersion ? 'Version needs verification' : 'PHP version not disclosed',
    httpStatus: targetCheck.status,
    phpVersion: targetCheck.phpVersion,
    versionSource: targetCheck.phpVersionSource,
    assessment: targetCheck.assessment,
    endpoint: targetCheck.endpoint
  };
}

function buildSourceQueries(apex, scopeType) {
  if (scopeType === 'publicSuffix') {
    const suffixUrl = new URL('https://crt.sh/');
    suffixUrl.searchParams.set('q', `%.${apex}`);
    suffixUrl.searchParams.set('output', 'json');
    const shodanUrl = new URL(`https://ctl.shodan.io/api/v1/domain/${encodeURIComponent(apex)}/hostnames`);
    return [
      { name: 'Shodan CTL', url: shodanUrl, parse: parseShodan, timeoutMs: 45_000 },
      { name: 'crt.sh (suffix query)', url: suffixUrl, parse: parseCrt, timeoutMs: 35_000 }
    ];
  }
  const crtUrl = new URL('https://crt.name/v1/search');
  crtUrl.searchParams.set('apex', apex);
  crtUrl.searchParams.set('format', 'json');
  crtUrl.searchParams.set('dates', '1');
  const shodanUrl = new URL(`https://ctl.shodan.io/api/v1/domain/${encodeURIComponent(apex)}/hostnames`);
  return [
    { name: 'Shodan CTL', url: shodanUrl, parse: parseShodan },
    { name: 'crt.name', url: crtUrl, parse: parseCrt }
  ];
}

function isVerifiedCandidate(finding) {
  return finding.check?.verifiedCandidate === true;
}

function buildReport({
  apex,
  scopeType,
  shouldProbe,
  discoveredCount,
  checkedHosts,
  batchCount,
  allFindings,
  candidates,
  targetCheck,
  errors,
  partial = false,
  cancelled = false
}) {
  const sortedFindings = [...allFindings].sort((a, b) => a.hostname.localeCompare(b.hostname));
  const sortedCandidates = [...candidates].sort((a, b) => a.hostname.localeCompare(b.hostname));
  const isPatchedFinding = (finding) =>
    finding.check?.assessment === 'At/above fixed release' || finding.check?.php2ShellFix === 'present' || finding.check?.verification === 'patched';
  const stats = {
    discoveredHostnames: discoveredCount,
    checkedHosts,
    sampledHostnames: shouldProbe ? checkedHosts : sortedFindings.length,
    batches: batchCount,
    candidateCount: sortedCandidates.length,
    warningCount: shouldProbe ? sortedFindings.filter((finding) => finding.check?.warning === true).length : 0,
    verificationFailedCount: shouldProbe ? sortedFindings.filter((finding) => finding.check?.verification === 'failed').length : 0,
    patchedCount: shouldProbe ? sortedFindings.filter(isPatchedFinding).length : 0,
    unknownCount: shouldProbe
      ? sortedFindings.filter((finding) => Number.isInteger(finding.check?.status) && !finding.check?.verifiedCandidate && !isPatchedFinding(finding)).length
      : 0,
    noResponseCount: shouldProbe ? sortedFindings.filter((finding) => !Number.isInteger(finding.check?.status)).length : 0,
    phpDetectedCount: shouldProbe ? sortedFindings.filter((finding) => finding.check?.phpPresent).length : 0,
    versionDetectedCount: shouldProbe ? sortedFindings.filter((finding) => finding.check?.phpVersion).length : 0,
    httpResponses: sortedFindings.filter((finding) => Number.isInteger(finding.check?.status)).length,
    http200Count: sortedFindings.filter((finding) => finding.check?.status === 200).length,
    http403Count: sortedFindings.filter((finding) => finding.check?.status === 403).length,
    otherHttpCount: sortedFindings.filter((finding) => Number.isInteger(finding.check?.status) && finding.check.status !== 200 && finding.check.status !== 403).length
  };
  const targetAssessment = buildTargetAssessment(scopeType, apex, shouldProbe, targetCheck);
  const batchWord = `batch${batchCount === 1 ? '' : 'es'}`;
  const errorNote = errors.length ? ' A CT source failed.' : '';
  let summary;
  if (shouldProbe) {
    const prefix = cancelled
      ? `Cancelled after checking ${stats.checkedHosts} of ${stats.discoveredHostnames} in ${batchCount} ${batchWord}`
      : `Found ${stats.discoveredHostnames}; checked ${stats.checkedHosts} in ${batchCount} ${batchWord}`;
    summary = `${prefix}. Potentially vulnerable: ${stats.warningCount}. Confirmed candidates: ${stats.candidateCount}. A version banner alone is not a confirmed candidate.${errorNote}`;
  } else if (scopeType === 'publicSuffix') {
    summary = `Passive discovery under ${apex}: ${stats.discoveredHostnames} hosts; sample ${stats.sampledHostnames}. No hosts were probed.${errorNote}`;
  } else {
    summary = `Passive discovery: ${stats.discoveredHostnames} hosts. No hosts were contacted.${errors.length ? ' Partial results; a CT source failed.' : ''}`;
  }

  return {
    domain: apex,
    scopeType,
    queriedAt: new Date().toISOString(),
    mode: shouldProbe ? 'passive+http' : 'passive',
    summary,
    partial,
    cancelled,
    activeCheck: Boolean(shouldProbe),
    sampleLimit: SAMPLE_BATCH_SIZE,
    maxSampleBatches: MAX_SAMPLE_BATCHES,
    stats,
    targetAssessment,
    sources: scopeType === 'publicSuffix'
      ? { shodanCtl: 'https://ctl.shodan.io/', crtSh: 'https://crt.sh/' }
      : { crtName: 'https://crt.name/', shodanCtl: 'https://ctl.shodan.io/' },
    cves: CVES,
    findings: shouldProbe ? sortedCandidates : sortedFindings,
    checks: shouldProbe ? sortedFindings : [],
    errors
  };
}

async function lookup(scope, activeCheck = true, onProgress = () => {}, dependencies = {}, signal = undefined) {
  if (signal?.aborted) throw abortError('Scan aborted.');
  const fetchSource = dependencies.requestJson || requestCachedJson;
  const probe = dependencies.probeHost || probeHost;
  const sample = dependencies.randomSample || randomSample;
  const onBatch = dependencies.onBatch || null;
  const stopOnCandidate = dependencies.stopOnCandidate !== false;
  const maxBatches = dependencies.maxBatches === undefined
    ? MAX_SAMPLE_BATCHES
    : Number.isInteger(dependencies.maxBatches) && dependencies.maxBatches > 0
      ? dependencies.maxBatches
      : null;
  const returnPartialOnAbort = Boolean(dependencies.returnPartialOnAbort);
  const { domain: apex, scopeType } = scope;

  onProgress({ phase: 'enumerating', domain: apex, scopeType });
  const sourceQueries = buildSourceQueries(apex, scopeType);
  const fetchSourceWithRetry = async (url, name, timeoutMs) => {
    try {
      return await fetchSource(url, name, timeoutMs, signal);
    } catch (error) {
      if (signal?.aborted || error?.name === 'AbortError') throw error;
      return fetchSource(url, name, timeoutMs, signal);
    }
  };
  const providers = await Promise.allSettled(
    sourceQueries.map(({ url, name, timeoutMs }) => fetchSourceWithRetry(url, name, timeoutMs))
  );
  if (signal?.aborted) throw abortError('Scan aborted.');

  const records = new Map();
  providers.forEach((result, index) => {
    if (result.status !== 'fulfilled') return;
    const source = sourceQueries[index];
    for (const row of source.parse(result.value)) {
      const item = typeof row === 'string' ? { hostname: row, firstSeen: null } : row;
      const hostname = cleanHost(item.hostname, apex);
      if (!hostname || (scopeType === 'publicSuffix' && hostname === apex)) continue;
      const current = records.get(hostname) || { hostname, firstSeen: null, sources: [] };
      if (!current.firstSeen && item.firstSeen) current.firstSeen = item.firstSeen;
      if (!current.sources.includes(source.name)) current.sources.push(source.name);
      records.set(hostname, current);
    }
  });

  if (scopeType === 'registrable') {
    const root = records.get(apex) || { hostname: apex, firstSeen: null, sources: [] };
    if (!root.sources.includes('Queried domain')) root.sources.push('Queried domain');
    records.set(apex, root);
  }

  const errors = providers.flatMap((result, index) => result.status === 'rejected'
    ? [{ source: sourceQueries[index].name, message: result.reason?.message || 'Source request failed.' }]
    : []);

  const shouldProbe = activeCheck;
  const discovered = [...records.values()];
  const discoveredByName = new Map(discovered.map((item) => [item.hostname, item]));
  onProgress({ phase: 'discovered', discovered: discovered.length, scopeType });
  let allFindings = shouldProbe
    ? []
    : scopeType === 'publicSuffix' ? sample(discovered, SAMPLE_BATCH_SIZE) : discovered;
  const probeResults = new Map();
  let checkedHosts = 0;
  let batchCount = 0;
  let candidates = [];
  let wasCancelled = false;

  const snapshot = (partial, cancelled) => {
    const findings = shouldProbe
      ? [...probeResults.entries()].map(([hostname, check]) => ({ ...discoveredByName.get(hostname), check }))
      : allFindings;
    const matched = shouldProbe
      ? findings.filter(isVerifiedCandidate)
      : findings;
    return buildReport({
      apex,
      scopeType,
      shouldProbe,
      discoveredCount: records.size,
      checkedHosts,
      batchCount,
      allFindings: findings,
      candidates: matched,
      targetCheck: scopeType === 'registrable' ? probeResults.get(apex) : null,
      errors,
      partial,
      cancelled
    });
  };

  if (shouldProbe) {
    const remainingCtl = discovered.filter(({ sources }) => sources.includes('Shodan CTL'));
    const remainingOther = discovered.filter(({ sources }) => !sources.includes('Shodan CTL'));
    const pullSample = (pool, limit) => {
      const selected = sample(pool, limit);
      const selectedNames = new Set(selected.map(({ hostname }) => hostname));
      for (let index = pool.length - 1; index >= 0; index -= 1) {
        if (selectedNames.has(pool[index].hostname)) pool.splice(index, 1);
      }
      return selected;
    };
    const totalBatches = maxBatches
      ? Math.min(maxBatches, Math.max(1, Math.ceil(discovered.length / SAMPLE_BATCH_SIZE)))
      : Math.max(1, Math.ceil(discovered.length / SAMPLE_BATCH_SIZE));
    const totalRounds = Math.max(1, Math.ceil(totalBatches / MAX_SAMPLE_BATCHES));

    while ((remainingCtl.length || remainingOther.length) && (!maxBatches || batchCount < maxBatches)) {
      if (signal?.aborted) {
        if (returnPartialOnAbort) { wasCancelled = true; break; }
        throw abortError('Scan aborted.');
      }
      const batch = [];
      if (scopeType === 'registrable' && batchCount === 0) {
        const root = [...remainingCtl, ...remainingOther].find(({ hostname }) => hostname === apex);
        if (root) {
          batch.push(root);
          for (const pool of [remainingCtl, remainingOther]) {
            const index = pool.findIndex(({ hostname }) => hostname === apex);
            if (index >= 0) pool.splice(index, 1);
          }
        }
      }
      batch.push(...pullSample(remainingCtl, SAMPLE_BATCH_SIZE - batch.length));
      if (batch.length < SAMPLE_BATCH_SIZE) {
        batch.push(...pullSample(remainingOther, SAMPLE_BATCH_SIZE - batch.length));
      }
      if (!batch.length) break;
      batchCount += 1;
      const currentRound = Math.ceil(batchCount / MAX_SAMPLE_BATCHES);
      onProgress({
        phase: 'checking',
        batch: batchCount,
        batches: totalBatches,
        round: currentRound,
        rounds: totalRounds,
        checked: checkedHosts,
        total: discovered.length
      });
      const result = await probeHosts(batch, (completedInBatch, batchTotal, hostname, check) => {
        onProgress({
          phase: 'checking',
          batch: batchCount,
          batches: totalBatches,
          round: currentRound,
          rounds: totalRounds,
          checked: checkedHosts + completedInBatch,
          total: discovered.length,
          batchCompleted: completedInBatch,
          batchTotal,
          hostname,
          hostPhase: check?.verification === 'passed' ? 'verified' : check?.warning ? 'checked' : 'next',
          verification: check?.verification || null
        });
      }, probe, scopeType === 'registrable' ? apex : null, signal, (phaseState) => {
        onProgress({
          phase: 'checking',
          batch: batchCount,
          batches: totalBatches,
          round: currentRound,
          rounds: totalRounds,
          checked: checkedHosts,
          total: discovered.length,
          hostname: phaseState.hostname,
          hostPhase: phaseState.hostPhase
        });
      });
      checkedHosts += result.checked;
      for (const [hostname, check] of result.results) probeResults.set(hostname, check);

      if (result.aborted) {
        if (returnPartialOnAbort) { wasCancelled = true; break; }
        throw abortError('Scan aborted.');
      }

      const partialReport = snapshot(true, false);
      candidates = partialReport.findings;
      if (onBatch) onBatch(partialReport);
      if (stopOnCandidate && candidates.length) break;
    }
    allFindings = [...probeResults.entries()].map(([hostname, check]) => ({
      ...discoveredByName.get(hostname),
      check
    }));
  }

  const finalReport = snapshot(wasCancelled, wasCancelled);
  onProgress({
    phase: wasCancelled ? 'cancelled' : 'complete',
    checked: checkedHosts,
    batches: batchCount,
    candidates: finalReport.findings.length,
    total: discovered.length
  });
  return finalReport;
}

export { MAX_SAMPLE_BATCHES, SAMPLE_BATCH_SIZE, applyVerification, buildTargetAssessment, lookup, probeHost, probeHosts };
