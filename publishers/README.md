# Issued publisher records

One folder per publisher id, written by the packer's `issue-publisher` and committed as it wrote it:

```
publishers/<id>/
  publisher.json        the record: the publisher's id, name, namespaces and public key
  publisher.sig         the intermediate's signature on the record
  intermediate.json     the intermediate that signed it
  intermediate.sig      the root's signature on the intermediate
  request.json          the request the record was issued from
  request.sig           the request's signature, under the record's key
  request.prev.sig      for a key replacement, the signature under the key it replaced
  receipt.md            the fingerprints, and what the request said
  retired/1/, 2/, ...   earlier records for this id, after each key replacement
```

**`hexide-root.pub`, at the top of this repository, is the root every record here is issued under.** Commit it with
the first record, from the folder `issue-publisher --out` wrote, and replace it only when HexIDE ships a new root. The
request check verifies every record against it, and stops once records are here without it.

**Nothing here is ever deleted.** A key replacement moves the live files to `retired/<n>/`, numbered 1, 2, 3 and so on
with no gaps. A revoked publisher's folder stays, with a `REVOKED.md` saying when and why. What actually revokes it is
HexIDE's signed revocation list, not this folder.

The request check reads this folder with `verify-request --ledger`, which refuses a request for an id, key or
namespace another record already holds. So an entry that doesn't parse stops every request until it's fixed.
