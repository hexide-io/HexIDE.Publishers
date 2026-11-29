// Reads a publisher record request from an issue made with the "Request a publisher record" form, and reports on it.
//
// Everything in an issue is written by whoever opened it, so every value read here is hostile. Nothing from an issue is
// ever put into a shell command or a script: the workflows hand this file the event's JSON, and it writes the request's
// files and its findings to folders. Only what it found is posted back, never what the issue said, except the packer's
// own report, which goes in a code block with the characters that could disguise text removed.
//
// The packer's verify-request is the check that matters. This file only gets the request to it, and says what it found.
'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const FIELDS = [
    { file: 'request.json', required: true, maxLength: 16 * 1024 },
    { file: 'request.sig', required: true, maxLength: 1024 },
    { file: 'request.prev.sig', required: false, maxLength: 1024 },
];

// The labels the checking workflow sets: exactly one at a time, after a run that finished.
const CHECK_LABELS = ['checks-passed', 'checks-failed', 'needs-review'];
const APPROVED = 'approved';
const MARKER = '<!-- hexide-publisher-request-check -->';

// The start of a P-256 private key as the packer writes it (base64 PKCS#8), and the PEM wrapper other tools use.
const PRIVATE_KEY = /MIG[HT]AgEAMBMGByqGSM49AgEGCCqGSM49AwEH|PRIVATE KEY/;

// Reads the form's fields from an issue body. A field is the text under its "### <file name>" heading, up to the next
// heading. Returns the files to write, or what is wrong; it never echoes the issue's text in what it returns.
function parseIssueBody(body) {
    const problems = [];
    if (typeof body !== 'string' || body.length === 0)
        return { files: {}, problems: ['The issue has no text. Open the request with the "Request a publisher record" form.'] };
    if (PRIVATE_KEY.test(body))
        return {
            files: {},
            problems: ['This issue looks like it holds a private key. Anything in an issue is public, so treat that key as '
                + 'lost: delete it from the issue, make a new key with request-publisher, and submit a new request.'],
        };

    const sections = new Map();
    let current = null;
    for (const line of body.replace(/\r\n?/g, '\n').split('\n')) {
        const heading = /^### (.*)$/.exec(line);
        if (heading) {
            current = heading[1].trim();
            if (sections.has(current)) {
                if (FIELDS.some(f => f.file === current))
                    problems.push(`The ${current} heading appears more than once.`);
                current = null;
                continue;
            }
            sections.set(current, []);
            continue;
        }
        if (current !== null) sections.get(current).push(line);
    }

    const files = {};
    for (const field of FIELDS) {
        const lines = sections.get(field.file);
        const value = lines === undefined ? '' : lines.join('\n').trim();
        if (value === '' || value === '_No response_') {
            if (field.required) problems.push(`${field.file} is missing.`);
            continue;
        }
        if (value.includes('\n')) {
            problems.push(`${field.file} must be one line, exactly as the packer wrote it.`);
            continue;
        }
        if (value.length > field.maxLength) {
            problems.push(`${field.file} is longer than any the packer writes.`);
            continue;
        }
        if (!/^[\x20-\x7E]+$/.test(value)) {
            problems.push(`${field.file} holds characters the packer never writes. Copy the file's text again, as it is.`);
            continue;
        }
        files[field.file] = value;
    }
    return { files: problems.length === 0 ? files : {}, problems };
}

// The SHA-256 the maintainer approves: of request.json's bytes, as the packer printed it.
function requestHash(files) {
    return files['request.json'] === undefined
        ? null
        : crypto.createHash('sha256').update(Buffer.from(files['request.json'], 'ascii')).digest('hex');
}

// The label a finished check earns. 3 is verified with something only a person can settle, so it's never a pass.
// Anything else (1 is a usage or I/O error) is the workflow's failure, not the request's, and earns no label.
function labelForExit(exitCode) {
    switch (exitCode) {
        case 0: return 'checks-passed';
        case 2: return 'checks-failed';
        case 3: return 'needs-review';
        default: return null;
    }
}

// The packer's report, safe to show: no control or format characters (bidirectional overrides among them, which could
// make one line read as another), and no more than a comment needs.
function sanitize(text, maxLength = 6000) {
    let clean = String(text).replace(/\r\n?/g, '\n').replace(/[\p{Cc}\p{Cf}]/gu, ch => (ch === '\n' || ch === '\t' ? ch : '\uFFFD'));
    if (clean.length > maxLength) clean = clean.slice(0, maxLength) + '\n[cut short]';
    return clean;
}

// A code fence longer than any run of backticks in the text, so the text can't close it.
function fenceFor(text) {
    const longest = Math.max(0, ...Array.from(String(text).matchAll(/`+/g), m => m[0].length));
    return '`'.repeat(Math.max(3, longest + 1));
}

// The key fingerprint verify-request printed, grouped and upper-case, or null.
function fingerprintFrom(report) {
    const match = /^ {2}Key fingerprint: ([0-9A-F]{4}(?: [0-9A-F]{4}){15})$/m.exec(String(report));
    return match ? match[1] : null;
}

// Best effort: whether the request's fingerprintUrl answers, over https only, and shows the key's fingerprint. It reads at
// most maxBytes and follows at most three redirects, each to https. It never returns what it read.
async function checkFingerprintUrl(url, fingerprint, options = {}) {
    const { fetchImpl = fetch, maxBytes = 64 * 1024, timeoutMs = 10_000, maxRedirects = 3 } = options;
    let current = url;
    for (let hop = 0; hop <= maxRedirects; hop++) {
        let address;
        try { address = new URL(current); } catch { return { state: 'unreadable', detail: 'not a valid address' }; }
        if (address.protocol !== 'https:' || address.username || address.password)
            return { state: 'unreadable', detail: hop === 0 ? 'not a plain https address' : 'redirected away from https' };
        let response;
        try {
            response = await fetchImpl(address, {
                redirect: 'manual',
                signal: AbortSignal.timeout(timeoutMs),
                headers: { 'user-agent': 'HexIDE.Publishers request check' },
            });
        } catch (error) {
            return { state: 'unreadable', detail: error && error.name === 'TimeoutError' ? 'timed out' : 'could not connect' };
        }
        const location = response.headers.get('location');
        if (response.status >= 300 && response.status < 400 && location) {
            try { current = new URL(location, address).toString(); } catch { return { state: 'unreadable', detail: 'a bad redirect' }; }
            continue;
        }
        if (!response.ok) return { state: 'unreadable', detail: `HTTP ${response.status}` };
        const text = await readBounded(response, maxBytes);
        const want = fingerprint.replace(/ /g, '');
        return text.replace(/[\s:]/g, '').toUpperCase().includes(want) ? { state: 'shown' } : { state: 'not-shown' };
    }
    return { state: 'unreadable', detail: 'too many redirects' };
}

async function readBounded(response, maxBytes) {
    if (!response.body) return '';
    const reader = response.body.getReader();
    const chunks = [];
    let total = 0;
    try {
        while (total < maxBytes) {
            const { done, value } = await reader.read();
            if (done) break;
            chunks.push(value);
            total += value.length;
        }
    } finally {
        reader.cancel().catch(() => {});
    }
    return Buffer.concat(chunks.map(c => Buffer.from(c))).subarray(0, maxBytes).toString('utf8');
}

// What a failed fetch is called. The comment shows it outside a code block, so nothing else gets through.
const FETCH_DETAILS = new Set(['not a valid address', 'not a plain https address', 'redirected away from https', 'timed out',
    'could not connect', 'a bad redirect', 'too many redirects']);

function describeFetchFailure(detail) {
    return FETCH_DETAILS.has(detail) || /^HTTP [1-5][0-9]{2}$/.test(String(detail)) ? detail : 'an unexpected failure';
}

function describeFingerprint(found) {
    if (!found) return 'not checked: the request didn\'t verify, so there is no key to look for';
    switch (found.state) {
        case 'shown': return 'the address answers, and shows the key\'s fingerprint';
        case 'not-shown': return 'the address answers, but doesn\'t show the key\'s fingerprint. Publish it there, then edit '
            + 'this issue, or say so in a comment';
        default: return `the address couldn't be read (${describeFetchFailure(found.detail)}). Check it's right and public`;
    }
}

// The check's comment. Only the hash, the labels and the packer's report vary, and the report is fenced and sanitised.
function renderComment({ outcome, hash, problems, report, fingerprint, runUrl }) {
    const headline = {
        'checks-passed': '**The request verifies.** A maintainer reviews it next.',
        'checks-failed': '**The request was refused.** Fix what the check says, then edit this issue with the new files.',
        'needs-review': '**The request verifies, with something only a person can settle.** A maintainer checks it by hand.',
        'unparsed': '**The request couldn\'t be read from this issue.**',
        'not-run': '**The check couldn\'t run.** That\'s a fault in this repository\'s workflow, not in the request. A '
            + 'maintainer will look.',
    }[outcome];
    const lines = [MARKER, headline, ''];
    if (problems && problems.length > 0) {
        for (const problem of problems) lines.push(`- ${problem}`);
        lines.push('');
    }
    if (hash) lines.push(`- Request SHA-256: \`${hash}\``);
    if (outcome !== 'unparsed' && outcome !== 'not-run') lines.push(`- Fingerprint address: ${describeFingerprint(fingerprint)}.`);
    if (runUrl && outcome === 'not-run') lines.push(`- [The check's run](${runUrl}) shows what went wrong.`);
    else if (runUrl && outcome !== 'unparsed')
        lines.push(`- [The check's run](${runUrl}), whose \`request-files\` artifact holds the files exactly as checked.`);
    if (report) {
        const clean = sanitize(report);
        const fence = fenceFor(clean);
        lines.push('', 'What `verify-request` said:', '', fence + 'text', clean, fence);
    }
    if (outcome === 'checks-passed' || outcome === 'needs-review')
        lines.push('', 'Only the organisation\'s owner can approve a request, by commenting `Approved sha256:` and its hash. '
            + 'Changing the request afterwards withdraws the approval, and so does a check that refuses it.');
    return lines.join('\n');
}

// ── The checking job: no token beyond reading this repository ───────────────

// node request.js extract <event.json> <request dir> <result dir>
function extractCommand(eventPath, requestDir, resultDir) {
    const event = JSON.parse(fs.readFileSync(eventPath, 'utf8'));
    const issue = event.issue || {};
    const { files, problems } = parseIssueBody(issue.body);
    fs.mkdirSync(resultDir, { recursive: true });
    if (problems.length === 0) {
        fs.mkdirSync(requestDir, { recursive: true });
        for (const [name, value] of Object.entries(files))
            fs.writeFileSync(path.join(requestDir, name), Buffer.from(value, 'ascii'), { flag: 'wx' });
    }
    let fingerprintUrl = null;
    try { fingerprintUrl = files['request.json'] ? JSON.parse(files['request.json']).fingerprintUrl : null; } catch { /* the packer says why */ }
    fs.writeFileSync(path.join(resultDir, 'extract.json'), JSON.stringify({
        issue: issue.number,
        problems,
        sha256: requestHash(files),
        fingerprintUrl: typeof fingerprintUrl === 'string' ? fingerprintUrl : null,
    }));
}

// node request.js fingerprint <result dir>: after verify-request has written verify.txt
async function fingerprintCommand(resultDir) {
    const extracted = JSON.parse(fs.readFileSync(path.join(resultDir, 'extract.json'), 'utf8'));
    const reportPath = path.join(resultDir, 'verify.txt');
    const fingerprint = fs.existsSync(reportPath) ? fingerprintFrom(fs.readFileSync(reportPath, 'utf8')) : null;
    const found = fingerprint && extracted.fingerprintUrl ? await checkFingerprintUrl(extracted.fingerprintUrl, fingerprint) : null;
    fs.writeFileSync(path.join(resultDir, 'fingerprint.json'), JSON.stringify(found));
}

// ── The reporting job: may comment and label, and runs nothing from the issue ─

function readResult(resultDir) {
    const read = name => {
        const file = path.join(resultDir, name);
        return fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : null;
    };
    const extracted = read('extract.json');
    const exit = read('verify-exit.txt');
    const fingerprint = read('fingerprint.json');
    return {
        extracted: extracted ? JSON.parse(extracted) : null,
        exitCode: exit === null ? null : Number.parseInt(exit.trim(), 10),
        report: read('verify.txt'),
        fingerprint: fingerprint ? JSON.parse(fingerprint) : null,
    };
}

async function report({ github, context, resultDir, runUrl }) {
    const { owner, repo } = context.repo;
    const number = context.payload.issue.number;
    const result = readResult(resultDir);

    // A newer edit starts a newer run. If the issue no longer holds what was checked, leave it to that run.
    const { data: issue } = await github.rest.issues.get({ owner, repo, issue_number: number });
    const current = parseIssueBody(issue.body);
    if (result.extracted && (result.extracted.sha256 !== requestHash(current.files)
        || JSON.stringify(result.extracted.problems) !== JSON.stringify(current.problems)))
        return;

    let outcome;
    let label = null;
    if (!result.extracted) outcome = 'not-run';
    else if (result.extracted.problems.length > 0) { outcome = 'unparsed'; label = 'checks-failed'; }
    else {
        label = labelForExit(result.exitCode);
        outcome = label ?? 'not-run';
    }

    const body = renderComment({
        outcome,
        hash: result.extracted ? result.extracted.sha256 : null,
        problems: result.extracted ? result.extracted.problems : [],
        report: outcome === 'not-run' ? null : result.report,
        fingerprint: result.fingerprint,
        runUrl,
    });
    const comments = await github.paginate(github.rest.issues.listComments, { owner, repo, issue_number: number, per_page: 100 });
    const mine = comments.find(c => c.user && c.user.type === 'Bot' && c.user.login === 'github-actions[bot]'
        && typeof c.body === 'string' && c.body.startsWith(MARKER));
    if (mine) await github.rest.issues.updateComment({ owner, repo, comment_id: mine.id, body });
    else await github.rest.issues.createComment({ owner, repo, issue_number: number, body });

    // A changed request is a new request: any earlier check's label goes, and so does the approval, unless the issue still
    // holds the very request approved and it isn't refused now. The hash covers request.json alone, so a signature replaced
    // after approval shows only as a refusal. Which request it is, is decided by hash, not by the event: GitHub reports a
    // body change on an edit of the title alone (measured 2026-11-29: changes.body.from was "").
    const remove = CHECK_LABELS.filter(l => l !== label);
    const has = new Set(issue.labels.map(l => (typeof l === 'string' ? l : l.name)));
    if (has.has(APPROVED) && (label === 'checks-failed' || approvedHash(comments) !== requestHash(current.files)))
        remove.push(APPROVED);
    for (const name of remove)
        if (has.has(name)) await github.rest.issues.removeLabel({ owner, repo, issue_number: number, name });
    if (label && !has.has(label)) await github.rest.issues.addLabels({ owner, repo, issue_number: number, labels: [label] });
    if (outcome === 'not-run') throw new Error('The check could not run; see the check job.');
}

// The hash the latest approval was for, from this workflow's own reply, or null. Only the workflow comments as
// github-actions[bot], so no one else can write one.
function approvedHash(comments) {
    let hash = null;
    for (const c of comments) {
        if (!c.user || c.user.type !== 'Bot' || c.user.login !== 'github-actions[bot]' || typeof c.body !== 'string') continue;
        const match = /^Approved: `([0-9a-f]{64})`/.exec(c.body);
        if (match) hash = match[1];
    }
    return hash;
}

// ── The approving job: the owner's comment, checked by user id ──────────────

async function approve({ github, context, approverId }) {
    const comment = context.payload.comment;
    if (!comment || !comment.user || comment.user.id !== approverId) return;
    const match = /^\s*Approved sha256:([0-9a-f]{64})\s*$/.exec(comment.body || '');
    if (!match) return;

    const { owner, repo } = context.repo;
    const number = context.payload.issue.number;
    const { data: issue } = await github.rest.issues.get({ owner, repo, issue_number: number });
    const labels = new Set(issue.labels.map(l => (typeof l === 'string' ? l : l.name)));
    const current = parseIssueBody(issue.body);
    const hash = requestHash(current.files);
    let reply;
    if (issue.state !== 'open' || !labels.has('requested') || labels.has('issued'))
        reply = 'Not approved: this isn\'t an open request.';
    else if (current.problems.length > 0 || hash === null) reply = 'Not approved: the request can\'t be read from this issue.';
    else if (hash !== match[1]) reply = `Not approved: the request in this issue now hashes to \`${hash}\`, not the hash approved.`;
    else if (labels.has('checks-failed')) reply = 'Not approved: the latest check refused this request.';
    else {
        await github.rest.issues.addLabels({ owner, repo, issue_number: number, labels: [APPROVED] });
        reply = `Approved: \`${hash}\`. The maintainer issues the record offline, and it appears in \`publishers/\` when it's done.`;
    }
    await github.rest.issues.createComment({ owner, repo, issue_number: number, body: reply });
}

module.exports = {
    parseIssueBody, requestHash, labelForExit, sanitize, fenceFor, fingerprintFrom, checkFingerprintUrl, renderComment,
    describeFetchFailure,
    extractCommand, fingerprintCommand, readResult, report, approve, approvedHash, CHECK_LABELS, MARKER,
};

if (require.main === module) {
    const [command, ...args] = process.argv.slice(2);
    if (command === 'extract') extractCommand(...args);
    else if (command === 'fingerprint') fingerprintCommand(...args).catch(error => { console.error(error); process.exit(1); });
    else { console.error('usage: request.js extract <event.json> <request dir> <result dir> | fingerprint <result dir>'); process.exit(1); }
}
