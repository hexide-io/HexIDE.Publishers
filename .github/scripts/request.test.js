// Run with: node --test .github/scripts/request.test.js
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const r = require('./request.js');

const REQUEST = '{"kind":"new","publisherId":"acme-tools","displayName":"Acme Tools","github":"octo-example",'
    + '"fingerprintUrl":"https://example.com/hexide-key.txt","publicKey":"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE"}';
const SIG = 'ZQYCfTJMCZt3NFN6Qy0Niywch6xz3mbns29xk4VB';
const FINGERPRINT = '48C8 0E5D 623E 7202 0040 281E FD6B B5CB 087C 4693 825D 770B 6698 5496 4D52 EE2E';

// An issue body as GitHub writes one from the form.
function body({ request = REQUEST, sig = SIG, prev = '_No response_', newline = '\n' } = {}) {
    return [
        '### request.json', '', request, '',
        '### request.sig', '', sig, '',
        '### request.prev.sig', '', prev, '',
        '### Public', '', '- [X] I understand everything above is public, and I haven\'t pasted a private key.',
    ].join(newline);
}

const sha256 = text => crypto.createHash('sha256').update(Buffer.from(text, 'ascii')).digest('hex');

// ── Reading the form ────────────────────────────────────────────────────────

test('a form-made issue gives back the exact files', () => {
    const { files, problems } = r.parseIssueBody(body());
    assert.deepEqual(problems, []);
    assert.deepEqual(files, { 'request.json': REQUEST, 'request.sig': SIG });
    assert.equal(r.requestHash(files), sha256(REQUEST));
});

test('Windows line endings and surrounding blank lines change nothing', () => {
    const { files } = r.parseIssueBody(body({ newline: '\r\n', request: `  ${REQUEST}  ` }));
    assert.equal(files['request.json'], REQUEST);
});

test('a rotation carries request.prev.sig', () => {
    const { files, problems } = r.parseIssueBody(body({ prev: 'cHJldmlvdXM=' }));
    assert.deepEqual(problems, []);
    assert.equal(files['request.prev.sig'], 'cHJldmlvdXM=');
});

for (const [name, issueBody, expected] of [
    ['no text', '', /no text/],
    ['no request.json', body({ request: '_No response_' }), /request\.json is missing/],
    ['no request.sig', body({ sig: '' }), /request\.sig is missing/],
    ['a request on two lines', body({ request: REQUEST.replace(',', ',\n') }), /must be one line/],
    ['a character the packer never writes', body({ request: REQUEST.replace('Acme', 'Acme\u202E') }), /characters the packer never writes/],
    ['a heading smuggled into a value', body({ request: `${REQUEST}\n### request.sig\n\nforged` }), /appears more than once/],
    ['an over-long signature', body({ sig: 'A'.repeat(1025) }), /longer than any/],
]) {
    test(`refused: ${name}`, () => {
        const { files, problems } = r.parseIssueBody(issueBody);
        assert.deepEqual(files, {}, 'nothing is written when anything is wrong');
        assert.ok(problems.some(p => expected.test(p)), problems.join(' | '));
    });
}

for (const [name, key] of [
    ['the packer\'s key file', 'MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg'],
    ['a PEM private key', '-----BEGIN EC PRIVATE KEY-----'],
]) {
    test(`a pasted private key is called out, wherever it is: ${name}`, () => {
        const { files, problems } = r.parseIssueBody(body({ prev: key }));
        assert.deepEqual(files, {});
        assert.equal(problems.length, 1);
        assert.match(problems[0], /treat that key as lost/);
        assert.ok(!problems[0].includes(key), 'the key is never repeated');
    });
}

test('problems never repeat the issue\'s text', () => {
    const hostile = '@everyone <img src=x> `';
    const { problems } = r.parseIssueBody(body({ request: `${hostile}\n${hostile}` }));
    for (const p of problems) assert.ok(!p.includes(hostile));
});

// ── Exit codes, and what a comment may show ─────────────────────────────────

test('only exit 0 passes; 3 needs a person; 1 and anything else are the workflow\'s fault', () => {
    assert.equal(r.labelForExit(0), 'checks-passed');
    assert.equal(r.labelForExit(2), 'checks-failed');
    assert.equal(r.labelForExit(3), 'needs-review');
    for (const code of [1, null, NaN, 4, -1]) assert.equal(r.labelForExit(code), null);
});

test('the report loses control and format characters, and keeps its lines', () => {
    const clean = r.sanitize('Display name: Acme\u202E sloot\u0007\nnext\tline');
    assert.equal(clean, 'Display name: Acme\uFFFD sloot\uFFFD\nnext\tline');
});

test('a report holding backticks can\'t close its fence', () => {
    const report = 'Display name: ```` ``` x';
    const comment = r.renderComment({ outcome: 'checks-failed', hash: sha256(REQUEST), problems: [], report, fingerprint: null });
    const fence = r.fenceFor(r.sanitize(report));
    assert.equal(fence, '`````');
    assert.ok(comment.includes(`${fence}text\n${r.sanitize(report)}\n${fence}`));
    assert.ok(comment.startsWith(r.MARKER));
});

test('the fingerprint is read from the packer\'s own line only', () => {
    assert.equal(r.fingerprintFrom(`Verified: a new publisher request\n  Key fingerprint: ${FINGERPRINT}\n`), FINGERPRINT);
    assert.equal(r.fingerprintFrom(`  Display name: x\n  Key fingerprint: ${FINGERPRINT.toLowerCase()}`), null);
    assert.equal(r.fingerprintFrom(`Display name:  Key fingerprint: ${FINGERPRINT}`), null);
});

// ── The fingerprint address ─────────────────────────────────────────────────

function fakeFetch(routes) {
    const calls = [];
    const impl = async (url) => {
        calls.push(String(url));
        const route = routes[String(url)];
        if (route instanceof Error) throw route;
        if (!route) return new Response('missing', { status: 404 });
        return new Response(route.body ?? null, { status: route.status ?? 200, headers: route.headers ?? {} });
    };
    return { impl, calls };
}

test('shown: the page holds the fingerprint, in any case and spacing', async () => {
    const { impl } = fakeFetch({ 'https://example.com/k': { body: `key: ${FINGERPRINT.toLowerCase().replace(/ /g, ':')}` } });
    assert.deepEqual(await r.checkFingerprintUrl('https://example.com/k', FINGERPRINT, { fetchImpl: impl }), { state: 'shown' });
});

test('not shown: the page answers without it', async () => {
    const { impl } = fakeFetch({ 'https://example.com/k': { body: 'nothing here' } });
    assert.deepEqual(await r.checkFingerprintUrl('https://example.com/k', FINGERPRINT, { fetchImpl: impl }), { state: 'not-shown' });
});

test('only https is fetched, and a redirect away from it stops', async () => {
    const { impl, calls } = fakeFetch({
        'https://example.com/a': { status: 302, headers: { location: 'http://example.com/b' } },
    });
    assert.equal((await r.checkFingerprintUrl('http://example.com/k', FINGERPRINT, { fetchImpl: impl })).state, 'unreadable');
    assert.deepEqual(await r.checkFingerprintUrl('https://example.com/a', FINGERPRINT, { fetchImpl: impl }),
        { state: 'unreadable', detail: 'redirected away from https' });
    assert.deepEqual(calls, ['https://example.com/a'], 'the http address is never fetched');
});

test('an https redirect is followed, a few times at most', async () => {
    const { impl } = fakeFetch({
        'https://example.com/a': { status: 301, headers: { location: '/b' } },
        'https://example.com/b': { body: FINGERPRINT },
    });
    assert.deepEqual(await r.checkFingerprintUrl('https://example.com/a', FINGERPRINT, { fetchImpl: impl }), { state: 'shown' });
    const loop = fakeFetch({ 'https://example.com/a': { status: 302, headers: { location: '/a' } } });
    assert.deepEqual(await r.checkFingerprintUrl('https://example.com/a', FINGERPRINT, { fetchImpl: loop.impl }),
        { state: 'unreadable', detail: 'too many redirects' });
    assert.equal(loop.calls.length, 4);
});

test('a failure says what kind, never the error\'s text', async () => {
    const { impl } = fakeFetch({ 'https://example.com/x': new TypeError('getaddrinfo ENOTFOUND secret.internal') });
    assert.deepEqual(await r.checkFingerprintUrl('https://example.com/x', FINGERPRINT, { fetchImpl: impl }),
        { state: 'unreadable', detail: 'could not connect' });
    const missing = fakeFetch({});
    assert.deepEqual(await r.checkFingerprintUrl('https://example.com/y', FINGERPRINT, { fetchImpl: missing.impl }),
        { state: 'unreadable', detail: 'HTTP 404' });
});

test('no more than the limit is read', async () => {
    const big = 'x'.repeat(200 * 1024) + FINGERPRINT;
    const { impl } = fakeFetch({ 'https://example.com/big': { body: big } });
    assert.deepEqual(await r.checkFingerprintUrl('https://example.com/big', FINGERPRINT, { fetchImpl: impl, maxBytes: 64 * 1024 }),
        { state: 'not-shown' });
});

// The page ends after 500 KiB, so a reader with no limit finishes too, and fails on the count rather than hanging.
test('a long page is read only up to the limit', { timeout: 10_000 }, async () => {
    let pulled = 0;
    const endless = new ReadableStream({
        pull(controller) {
            if (++pulled > 500) controller.close();
            else controller.enqueue(new Uint8Array(1024).fill(0x78));
        },
    });
    const fetchImpl = async () => new Response(endless, { status: 200 });
    assert.deepEqual(await r.checkFingerprintUrl('https://example.com/endless', FINGERPRINT, { fetchImpl, maxBytes: 64 * 1024 }),
        { state: 'not-shown' });
    assert.ok(pulled < 100, `read ${pulled} chunks`);
});

// ── The checking job's files ────────────────────────────────────────────────

test('extract writes the exact bytes, and nothing when the request can\'t be read', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'publishers-'));
    const event = path.join(dir, 'event.json');
    fs.writeFileSync(event, JSON.stringify({ issue: { number: 7, body: body({ newline: '\r\n' }) } }));
    r.extractCommand(event, path.join(dir, 'request'), path.join(dir, 'result'));
    assert.deepEqual(fs.readFileSync(path.join(dir, 'request', 'request.json')), Buffer.from(REQUEST, 'ascii'));
    assert.equal(fs.existsSync(path.join(dir, 'request', 'request.prev.sig')), false);
    const extracted = JSON.parse(fs.readFileSync(path.join(dir, 'result', 'extract.json'), 'utf8'));
    assert.deepEqual(extracted, { issue: 7, problems: [], sha256: sha256(REQUEST), fingerprintUrl: 'https://example.com/hexide-key.txt' });

    const bad = path.join(dir, 'bad');
    fs.writeFileSync(event, JSON.stringify({ issue: { number: 8, body: body({ sig: '' }) } }));
    r.extractCommand(event, path.join(bad, 'request'), path.join(bad, 'result'));
    assert.equal(fs.existsSync(path.join(bad, 'request')), false);
    fs.rmSync(dir, { recursive: true, force: true });
});

// ── The reporting and approving jobs, against a fake GitHub ─────────────────

function fakeGitHub({ issueBody = body(), labels = ['requested'], comments = [], state = 'open' } = {}) {
    const calls = [];
    const issue = { body: issueBody, labels: labels.map(name => ({ name })), state };
    const rest = {
        issues: {
            get: async () => ({ data: issue }),
            listComments: 'listComments',
            createComment: async a => { calls.push(['createComment', a.body]); },
            updateComment: async a => { calls.push(['updateComment', a.comment_id, a.body]); },
            addLabels: async a => { calls.push(['addLabels', ...a.labels]); },
            removeLabel: async a => { calls.push(['removeLabel', a.name]); },
        },
    };
    return { github: { rest, paginate: async () => comments }, calls };
}

function context(payload) {
    return { repo: { owner: 'hexide-io', repo: 'HexIDE.Publishers' }, payload: { issue: { number: 7 }, ...payload } };
}

function resultDir({ problems = [], hash = sha256(REQUEST), exit = '0', report = `  Key fingerprint: ${FINGERPRINT}\n` } = {}) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'publishers-result-'));
    fs.writeFileSync(path.join(dir, 'extract.json'), JSON.stringify({ issue: 7, problems, sha256: problems.length ? null : hash }));
    if (exit !== null) fs.writeFileSync(path.join(dir, 'verify-exit.txt'), exit + '\n');
    if (report !== null) fs.writeFileSync(path.join(dir, 'verify.txt'), report);
    fs.writeFileSync(path.join(dir, 'fingerprint.json'), JSON.stringify({ state: 'shown' }));
    return dir;
}

test('a passing check comments once, labels, and withdraws an approval of an older request', async () => {
    const { github, calls } = fakeGitHub({ labels: ['requested', 'checks-failed', 'approved'] });
    await r.report({ github, context: context({ action: 'opened' }), resultDir: resultDir(), runUrl: 'https://example.com/run' });
    assert.equal(calls[0][0], 'createComment');
    assert.ok(calls[0][1].includes(sha256(REQUEST)));
    assert.deepEqual(calls.slice(1), [['removeLabel', 'checks-failed'], ['removeLabel', 'approved'], ['addLabels', 'checks-passed']]);
});

const bot = (id, body) => ({ id, user: { type: 'Bot', login: 'github-actions[bot]' }, body });

// GitHub reports a body change on a title-only edit (changes.body.from is ""), so the approval follows the hash, not the
// event.
test('an edit that leaves the approved request as it was keeps the approval, and the comment is updated, not repeated', async () => {
    const forged = { id: 42, user: { type: 'User', login: 'octo-example' }, body: `${r.MARKER}\nforged` };
    const comments = [forged, bot(41, `${r.MARKER}\nold`), bot(43, `Approved: \`${sha256(REQUEST)}\`. The maintainer issues it.`)];
    const { github, calls } = fakeGitHub({ labels: ['requested', 'checks-passed', 'approved'], comments });
    await r.report({ github, context: context({ action: 'edited', changes: { body: { from: '' } } }), resultDir: resultDir() });
    assert.deepEqual(calls.map(c => c.slice(0, 2)), [['updateComment', 41]]);
});

test('the approval goes when the request isn\'t the one approved, or an approval was claimed by anyone but the workflow', async () => {
    const other = 'f'.repeat(64);
    for (const comments of [
        [bot(43, `Approved: \`${other}\`.`)],
        [bot(43, `Approved: \`${sha256(REQUEST)}\`.`), bot(44, `Approved: \`${other}\`.`)],
        [{ id: 45, user: { type: 'User', login: 'imojenisys' }, body: `Approved: \`${sha256(REQUEST)}\`.` }],
        [],
    ]) {
        const { github, calls } = fakeGitHub({ labels: ['requested', 'checks-passed', 'approved'], comments });
        await r.report({ github, context: context({ action: 'edited' }), resultDir: resultDir() });
        assert.deepEqual(calls.filter(c => c[0] !== 'createComment'), [['removeLabel', 'approved']]);
    }
});

// Measured in the sandbox: a signature replaced after approval leaves request.json, and so the hash, as approved.
test('a refusal withdraws the approval, even of the request approved', async () => {
    const comments = [bot(43, `Approved: \`${sha256(REQUEST)}\`.`)];
    const { github, calls } = fakeGitHub({ labels: ['requested', 'checks-passed', 'approved'], comments });
    await r.report({ github, context: context({ action: 'edited' }), resultDir: resultDir({ exit: '2' }) });
    assert.deepEqual(calls.filter(c => c[0] !== 'createComment'),
        [['removeLabel', 'checks-passed'], ['removeLabel', 'approved'], ['addLabels', 'checks-failed']]);
});

test('the latest approval reply is the one that counts', () => {
    const a = 'a'.repeat(64);
    const b = 'b'.repeat(64);
    assert.equal(r.approvedHash([bot(1, `Approved: \`${a}\`.`), bot(2, 'Not approved: x'), bot(3, `Approved: \`${b}\`.`)]), b);
    assert.equal(r.approvedHash([bot(1, `Not approved: \`${a}\``)]), null);
});

test('exit 3 needs review, and 2 is refused', async () => {
    for (const [exit, label] of [['3', 'needs-review'], ['2', 'checks-failed']]) {
        const { github, calls } = fakeGitHub();
        await r.report({ github, context: context({ action: 'opened' }), resultDir: resultDir({ exit }) });
        assert.deepEqual(calls.at(-1), ['addLabels', label]);
    }
});

test('a check that couldn\'t run labels nothing, says so, and fails the job', async () => {
    const { github, calls } = fakeGitHub({ labels: ['requested', 'checks-passed', 'approved'] });
    await assert.rejects(r.report({ github, context: context({ action: 'opened' }), resultDir: resultDir({ exit: '1' }) }));
    assert.match(calls[0][1], /couldn't run/);
    assert.deepEqual(calls.slice(1), [['removeLabel', 'checks-passed'], ['removeLabel', 'approved']]);
});

test('a run for an older version of the request leaves the issue to the newer run', async () => {
    const { github, calls } = fakeGitHub({ issueBody: body({ request: REQUEST.replace('Acme Tools', 'Acme Tools 2') }) });
    await r.report({ github, context: context({ action: 'edited', changes: { body: {} } }), resultDir: resultDir() });
    assert.deepEqual(calls, []);
});

const OWNER = 288158989;

test('only the owner\'s id approves, and only the hash the issue holds now', async () => {
    const hash = sha256(REQUEST);
    const cases = [
        [{ id: 1, login: 'imojenisys' }, `Approved sha256:${hash}`, []],
        [{ id: OWNER, login: 'renamed' }, `Approved sha256:${'0'.repeat(64)}`, [['createComment']]],
        [{ id: OWNER, login: 'renamed' }, 'Looks fine', []],
        [{ id: OWNER, login: 'renamed' }, `Approved sha256:${hash}`, [['addLabels', 'approved'], ['createComment']]],
    ];
    for (const [user, text, expected] of cases) {
        const { github, calls } = fakeGitHub();
        await r.approve({ github, context: context({ comment: { user, body: text } }), approverId: OWNER });
        assert.deepEqual(calls.map(c => (c[0] === 'createComment' ? ['createComment'] : c)), expected, text);
    }
});

test('a closed issue, or one that isn\'t a request, isn\'t approved', async () => {
    for (const setup of [{ state: 'closed' }, { labels: [] }]) {
        const { github, calls } = fakeGitHub(setup);
        await r.approve({ github, context: context({ comment: { user: { id: OWNER }, body: `Approved sha256:${sha256(REQUEST)}` } }), approverId: OWNER });
        assert.deepEqual(calls.map(c => c[0]), ['createComment']);
        assert.match(calls[0][1], /isn't an open request/);
    }
});

test('an approval is refused while the latest check refuses the request, or once it is issued', async () => {
    for (const [labels, expected] of [[['requested', 'checks-failed'], /latest check refused/], [['requested', 'issued'], /isn't an open request/]]) {
        const { github, calls } = fakeGitHub({ labels });
        await r.approve({ github, context: context({ comment: { user: { id: OWNER }, body: `Approved sha256:${sha256(REQUEST)}` } }), approverId: OWNER });
        assert.deepEqual(calls.map(c => c[0]), ['createComment']);
        assert.match(calls[0][1], expected);
    }
});

test('a fetch failure is shown only as one of the values this file writes', () => {
    for (const known of ['timed out', 'HTTP 404', 'redirected away from https']) assert.equal(r.describeFetchFailure(known), known);
    for (const odd of ['HTTP 404 [click](https://evil.example)', '<img src=x>', undefined, 'HTTP 4040'])
        assert.equal(r.describeFetchFailure(odd), 'an unexpected failure');
    const comment = r.renderComment({ outcome: 'checks-passed', hash: sha256(REQUEST), problems: [], report: '',
        fingerprint: { state: 'unreadable', detail: '[click](https://evil.example)' } });
    assert.ok(!comment.includes('evil.example'));
});

test('the run link names the request files only when there are some', () => {
    const url = 'https://example.com/run';
    const withFiles = r.renderComment({ outcome: 'checks-passed', hash: sha256(REQUEST), problems: [], report: '', fingerprint: null, runUrl: url });
    assert.match(withFiles, /request-files/);
    for (const outcome of ['not-run', 'unparsed']) {
        const comment = r.renderComment({ outcome, hash: null, problems: [], report: null, fingerprint: null, runUrl: url });
        assert.doesNotMatch(comment, /request-files/);
    }
    assert.match(r.renderComment({ outcome: 'not-run', problems: [], runUrl: url }), /shows what went wrong/);
});
