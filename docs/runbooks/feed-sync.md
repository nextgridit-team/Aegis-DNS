# Feed sync: refusals, line grammar and truncation limits

This runbook is for the operator whose feed stopped updating, and for the one who is about to
publish a source for the first time. It answers three questions: what the sync verdict means,
which lines a dialect can read, and what a sync cannot tell you about a body that looks whole.

## A refused body changes nothing

A sync is decided per response, and every refusal is whole-document. A body that is refused is
not partly applied: no entry is written, no entry is deleted, and the next publish reports
`unchanged: true` at the same generation. The previous entries keep serving. The following
complete body syncs normally — a refusal is a verdict about one response, not a latch on the
feed, so there is nothing to reset.

The body that clears a feed is a document the dialect can read, with no names and at least one
comment; a body that reads cleanly, yields no names and carries no comment — `0.0.0.0` on its
own, or nothing but blank lines — is refused as `refused_empty` and leaves the entries in place.
Zero bytes is a fetch failure. A body holding a line
the dialect cannot read is refused earlier, as `parse_failed`, and that too leaves the entries in
place: the two verdicts describe different failures, the effect on the feed is the same. To empty
a feed deliberately, publish a comment and no names.

Measured on a feed holding two entries, a body of exactly `# 502 Bad Gateway` (one comment line)
syncs `ok` with `entries_written: 0` and `entries_deleted: 2`, and the feed then holds none. An
RPZ document carrying only zone furniture — a `$TTL` directive and an SOA, for instance — is
comments and no names too, so it clears an RPZ feed the same way. An `A`, `AAAA`, `MX` or `TXT`
record is not furniture: at a policy owner it is a local-data policy record, the walled-garden
form of a block, so a body made of them is a valid feed and imports one block per record. The
record's data is kept as the entry's sink and the answer is simplified to NXDOMAIN, which the
sync row counts as `redirect_collapsed` — the same count a `CNAME` to a walled-garden target
raises. The 200 `SyncReport` has no `detail` field, so the count is read from the row, never from
the response body. This build does not serve the address a local-data record names.

That is also the hazard, and it is worth stating rather than hiding: because a comment is all an
empty feed has to carry, a server or proxy error page whose body begins with `#` is
indistinguishable from an operator's deliberate "this list is empty now". `502 Bad Gateway`, or
a body opening with any other non-comment text, is refused as `parse_failed` and changes nothing;
`# 502 Bad Gateway` is a comment, so it syncs `ok` and clears the feed. This build does not
refuse a comment-only body: that would remove the only way a source can say "empty", and no rule
can tell a deliberate empty list from a proxy page that starts with a hash. A body of comments is
a valid empty feed. If the source looks like an error page, check it before syncing.

## Outcome values, and which route reports them

The seven values below are the published `SyncReport.outcome` enum, so a client can branch on
them. They are not reported the same way by both sync routes, and the route that syncs one feed
is the one that does not return a report on a refusal:

| route | `ok` / `unchanged` | the four refusal verdicts | `error` |
| --- | --- | --- | --- |
| `POST /api/v1/feeds/{id}/sync` | `200` with a `SyncReport` | `502` with a Problem body, `code: upstream_failed` | `500` with a Problem body, `code: internal`, `detail` = the syncer's own error text, and no report |
| `POST /api/v1/feeds/sync` | `200` with a `SyncAllReport` | still `200`; one `reports[]` entry per feed that is enabled | still `200`; one `error` report per feed |

The four refusal verdicts are `truncated`, `parse_failed`, `refused_empty` and `fetch_failed`:
each is a decision this build reached about the source. `error` is the absence of a decision — the
feed could not be synced at all — so the single-feed route answers `500`, not `502`, and there is
no `outcome` field to read.

`409` on these two routes has two causes, and they mean different things. One is a feed whose row
is disabled outside the API: nothing is synced, and this build has no route that pauses a feed —
registration refuses `enabled: false` with `422`, and there is no update route — so that cause is
reachable only by an out-of-band edit. The other is a reused `Idempotency-Key`: sending the same
key with a different body answers `409` with `this Idempotency-Key was already used with a
different request body; the stored result is for the original body and was not replayed`, and
here the first call *did* apply — a `409` from a key conflict is not evidence that nothing
synced. Read the sync row, or the feed's entries, before concluding anything from the status.

A single-feed sync that does not apply is a failed call, not a success with a sad field. The
answer is `502 application/problem+json` whose `detail` reads `sync <outcome>: <cause>` — for
example `sync parse_failed: body is markup, not a feed (its first non-space byte is '<'):
refusing to parse it`. That body carries no `outcome` field, no `entries_written`, no
`entries_deleted` and no `entry_count`: the verdict is a prefix of a human-readable string, not a
field. So the four refusal verdicts (`truncated`, `parse_failed`, `refused_empty`,
`fetch_failed`) never appear in a `SyncReport` on this route; read the `detail` prefix, or read
the sync row, which records the same text with the counts the refusal left untouched. `error` is
not one of the four: it reports that no verdict was reached for that feed at all, so there is
nothing to read a cause out of beyond the syncer's own error text.

A feed row that is disabled outside the API is skipped by that route entirely: it gets no
`reports[]` entry and is counted in neither `ok` nor `failed`, so the two counts can be smaller
than the number of registered feeds with nothing in the response saying why. Compare against the
feed listing if the totals look short.

`POST /api/v1/feeds/sync` is the route that reports refusals in structured form: it answers `200`
with `{reports: [...], ok, failed}`, and every report — applied or refused — carries `outcome`,
`sync_id`, `entries_written`, `entries_deleted`, `entry_count` and `drop_count`. `detail` is
present only when there is a cause to read: a refused report carries it, an applied one omits it.
On a refusal each count is zero.

| outcome | meaning | entries | generation |
| --- | --- | --- | --- |
| `ok` | the body was parsed and applied | written and deleted as reported | may move |
| `unchanged` | the source answered not-modified, or the digest matched | untouched | unmoved |
| `truncated` | the body arrived incomplete and was refused | untouched | unmoved |
| `parse_failed` | the body is markup, or has a line this dialect cannot read | untouched | unmoved |
| `refused_empty` | no entry was produced and the body does not state that the list is empty | untouched | unmoved |
| `fetch_failed` | the source did not answer, or answered with no usable body | untouched | unmoved |
| `error` | the sync could not be carried out at all, so there is no per-feed verdict | untouched | unmoved |

`entries_written` and `entries_deleted` are zero on every refusal that reports them, and a
refusal that reports a non-zero count is a defect: the report and the stored rows disagree.

## What each dialect can read

Every supported dialect is a plain-text, line-oriented list, and each line ends in one of three
ways: it contributes entries, it is counted as a drop, or it refuses the whole document. A line
that matches one of the shapes below contributes entries — one per name, if it names several — or
a counted drop, where the line is a shape this dialect reads and what it carries is not a name to
block: a sink address with no name after it (`0.0.0.0` on its own) is a truncated mapping and is
dropped, and a name the normaliser rejects — an address, a path or port, a public suffix, a
hosts-file self entry — is dropped. A line that matches none of the shapes is not a line of that
document, and the document is refused as `parse_failed`. Comments and blank lines are neither
kind: they state that there is nothing to import on that line, and they are counted so that
entries plus drops equals the lines read. There are two refusal shapes, and they carry different
things:

- **an unreadable line** names the dialect, the line number and a bounded, escaped quote of the
  line: `intelligence: the body is not in this adapter's format: line 1 of this hosts document
  is not a sink address followed by one or more names, one bare domain name, a # comment or a
  blank line; it reads "502 Bad Gateway"`. A UTF-8 byte-order mark (U+FEFF) at the very start of
  the document is stepped over, and the rest of line 1 is read normally; a mark anywhere after
  that belongs to no line any dialect defines, so the line carrying it refuses the whole
  document the same way, and the quote shows the mark escaped as `\ufeff`. A line holding
  nothing but a mark is not a blank line: it refuses the document too.
- **a markup body** is refused before any line is read, so it carries no line number and no
  quote: `body is markup, not a feed (its first non-space byte is '<'): refusing to parse it`.
  Anything whose first non-space character is `<` takes this shape — a full page, a snippet, or
  markup indented behind spaces or tabs.

Either refusal exists because the alternative is worse: a parser that hunts a line for
name-shaped words turns a proxy's `502 Bad Gateway` page into three subdomain rules named `502`,
`bad` and `gateway`, and the next publish deletes the feed it was supposed to refresh.

### hosts (also `auto` and an omitted dialect)

- a sink address followed by one or more names: `0.0.0.0 name.example other.example`
- one bare domain name: `name.example`
- a `#` comment, including a trailing note after a mapping or a bare name
- a blank line

The sink may be any address literal, including `0.0.0.0` and `127.0.0.1`; extra names on one
line are separate entries. A line with two or more words and no address in front is not a hosts
line — a bare list names one domain per line.

### adblock (`adblock` and `adblockplus`)

- `||name.example^` with optional `$modifiers`
- one bare domain name
- `!` comment, `#` comment, or the `[Adblock Plus 2.0]` header
- `@@||name.example^` exception, element-hiding and script rules, unknown modifiers, and
  path-or-port rules: recognized and dropped with a counted reason, not imported

A rule's pattern is a single token. A line whose pattern carries whitespace is prose, not a
rule, and it refuses the document.

### rpz

- `owner [TTL] [class] CNAME target`
- `owner [TTL] [class] A|AAAA|MX|TXT data` — a local-data record at a policy owner
- `;` comment, anywhere on the line
- zone furniture: a `$` directive, the apex `@`, SOA and NS records, and a parenthesised
  multi-line record body
- targets: `.` blocks, `rpz-passthru.` is dropped as an exception, any other target is imported
  as a block and counted as a collapsed walled garden

An `A`, `AAAA`, `MX` or `TXT` record is **not** furniture. Furniture says what the zone is;
these records say what the zone wants a name to resolve to, which is a walled garden stated with
a record type instead of a `CNAME` target. This build reads them as such: the owner is imported
as a block, the record's data (`10.0.0.1`, `0 wgmail.example.`, `"v=spf1 -all"`) is kept as the
entry's sink for provenance, and the answer is simplified to NXDOMAIN because this build serves
no walled-garden answer. That simplification is counted, exactly as the `CNAME` form is: the
sync row's `detail` reads `redirect_collapsed=N (a walled garden is answered NXDOMAIN)`.
An applied sync carries no `detail` on either response — `detail` is present only when there is
a cause to read — so read the count from the sync row, not from the response body. A body made
only of these records is a valid feed holding one block per record; a mixed body keeps both the
`CNAME` rules and the local-data rules. A record type outside that set — `PTR`, `SRV`, `NAPTR` —
is still not a line this dialect reads, and refuses the document as `parse_failed`.

## Truncation: what is caught and what is not

A partial body is never evidence about a whole feed, so an incomplete body is refused as
`truncated` and the previous entries stay. Three signals are used:

- a response that stops short of the `Content-Length` it declared — the HTTP transport reports
  the short read and the sync records `truncated`;
- a transfer that ends before its framing does, including a chunk cut mid-chunk;
- a final line with no terminating newline, since all three dialects are newline-delimited.

The third signal has a stated cost. A **complete** document whose publisher omits the final
newline is refused as truncated as well. That is a false negative by design: the rule cannot
tell a complete document from a prefix cut mid-line, and the answer that keeps the last good
feed is the one it takes. Add the newline at the source.

What the rule cannot see: a prefix cut **exactly on a line boundary**, on a response with no
declared `Content-Length` and no failing chunked framing, is indistinguishable from a complete
body. Every line is whole, there is no length to compare and no checksum to verify, so such a
prefix syncs and replaces the feed. The declared-length and transport checks cover the cases
where the response says how much it meant to send; the trailing-newline rule is the remaining
signal, not a proof of completeness.

## Diagnosing a refusal

1. Read the cause. A single-feed sync puts it in the Problem body's `detail` (`sync
   <outcome>: <cause>`); sync all puts it in each report's `detail`. An unreadable line is named
   by dialect, line number and an escaped quote of the line, so a control byte, a NUL or a cut
   multi-byte character is visible as its escape rather than silently changing the message. A
   markup refusal carries only the fixed sentence above, with no line and no quote, because
   nothing was read line by line.
2. Open the source at that line, or — for a markup refusal, which names no line — open the URL
   itself. A `parse_failed` for a body that starts with an error sentence or an error object
   means the URL answered with a proxy or server page, not with the list.
3. Fix the source, then sync again. The refusal has changed nothing, so the recovery is the
   next successful body and needs no repair step.
