# HexIDE Publishers

This repository holds HexIDE's publisher records: the requests for them, and the public list of every record issued.

A publisher record lets HexIDE verify add-ins signed with the publisher's key. HexIDE trusts a record only if it chains to
the root that HexIDE ships. [TRUST.md](https://github.com/hexide-io/HexIDE/blob/main/TRUST.md) describes the chain, what
each key does, and how revocation works.

## Asking for a record

1. Make a request with HexIDE's packer, `request-publisher`, as TRUST.md describes. It makes your key, writes
   `request.json` and `request.sig`, and prints your key's fingerprint and the request's SHA-256.
2. Publish the fingerprint at the https address the request names, on your own site.
3. Open an issue with the **Request a publisher record** form, from the GitHub account the request names, and paste in
   the two files.

**Everything in a request is public, and stays public.** That's deliberate: anyone can see where each record came from.
Never paste your private key. If you do, treat it as lost and start again with a new one.

To replace your key under an id you already hold, make the request with `--previous-key`, and paste `request.prev.sig`
as well.

## What happens to a request

1. **A check runs** when the issue is opened, and again whenever it's edited. It runs the packer's
   `verify-request` against the records already issued, then comments with what it found and the request's SHA-256. It
   also looks for the key's fingerprint at the address the request gives. The check never signs anything, and holds
   nothing that could.
2. **The maintainer reviews it.** Only the organisation's owner can approve, by commenting `Approved sha256:` and the
   request's hash. Changing the request afterwards withdraws the approval, and so does a check that refuses it.
3. **The record is issued offline,** on a machine that never touches this repository's workflows. `issue-publisher`
   repeats every check, with the current revocation list, and signs only the request whose hash was approved.
4. **The record is committed** under `publishers/<id>/`, and the issue is labelled `issued` and closed.

The labels say where a request is:

| Label | Meaning |
|---|---|
| `requested` | Opened with the form. |
| `checks-passed` | `verify-request` verified it. |
| `needs-review` | It verified, with something only a person can settle, such as a key replacement. |
| `checks-failed` | It was refused, or couldn't be read from the issue. The comment says why. |
| `approved` | The owner approved this exact request. A change to it, or a check that refuses it, removes this. |
| `issued` | Its record is in `publishers/`. |

A check that couldn't run at all, through a fault in this repository rather than the request, adds none of the check
labels, and says so.

## The list of records

[`publishers/`](publishers/) holds one folder per publisher id. Its README describes the layout. A record is never
deleted: a revoked publisher's folder stays, marked as revoked.

## Licence

The scripts and workflows here are under the MIT licence. Publisher records are public data, published so anyone can
check them.
