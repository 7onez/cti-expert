# OPSEC checklist — investigating scam and threat infrastructure with cti-expert

What `/opsec` prints. It protects you, your sources and the victims while you work on hostile
infrastructure. It is not a guide to hiding from law enforcement, destroying evidence or
accessing systems you have no right to access; none of that belongs here.

The rule behind every line: **your IP, your accounts, your uploads and your clicks are
selectors the operator can see.** Assume they watch their logs, their sandboxes and their panels.

## Before you touch anything

- [ ] **Posture.** `intel.py scope <case>`: which hosts are no-touch, is a victim's own site
      involved? No-touch hosts get passive collection only (`/snapshots`, urlscan search,
      Wayback, prior scans), which never reaches the target.
- [ ] **Egress.** Configure a proxy with `/cti-proxy`, then run
      `python3 scripts/proxy/proxy.py status --probe` (the same probe as the `/cti` preflight)
      or `proxy.py test` and confirm each exit IP is not yours. With a pool set, a dead pool fails
      closed; do not "fix" that with `allow-direct` on a hostile case.
- [ ] **Browser.** Camofox is the only browser the skill drives. For your own manual visits use
      your own `--user` profile (never a `cti-*` collector profile) and never your daily,
      logged-in browser. Run it on a clean VPS or VM for malware or darknet targets.
- [ ] **Spend and outbound gates.** Decide up front whether this case may upload anything:
      `--free-only` / `scope.json` `no_spend` stops AnyRun uploads. Leave `ANYRUN_ALLOW_PUBLIC`
      unset unless you accept that a public task is world-readable and cannot be recalled.
- [ ] **Persona.** Anything that logs in goes through Engage with a synthetic persona from
      `intel.py persona` — never your own name, e-mail, phone or reused password. Engage refuses
      a non-synthetic persona and direct egress; keep it that way. A sign-up may use a public SMS
      number that anyone can read: put nothing real in that account.

## While you work

- [ ] **Links you open.** Share and short links carry the sharer's identity and often a unique
      tracking token. Read them with `/sharelink <url> --no-follow` first (nothing contacted);
      follow them only through the proxy. Strip tracking parameters before you pass a link on.
- [ ] **Files you open.** Treat documents and images from the case as hostile: open them in a VM
      without network, since an embedded image or a canary link tells the sender who opened it.
- [ ] **Third-party lookups disclose.** `breach_names.py`, sandbox submissions and paid pivots
      send the selector to a vendor. Run them only when the case needs that answer.
- [ ] **Victims' data.** Count victims in payout widgets and leaked lists; do not profile them,
      do not run breach or phone lookups on them, and keep their data in the case store only.
      Never paste it into a public tool, chat or sandbox.
- [ ] **Evidence custody.** Capture with `/screenshot` or `intel.py capture`, cite the
      `capture_sha256`, keep originals sealed, analyse copies. Keep the custody log's
      `custody_head` anchor somewhere separate; check it with
      `wp_capture.py --check-log --case <case> --expected-head SHA256:COUNT`.
- [ ] **What actually ran.** `/tool-calls <case>` shows what the model called and
      `/exhaust <case>` which collection layers fired. `/egress-report <case>` shows which requests
      went direct, which went through the proxy, and which DNS lookups left your machine.

## Signs you were noticed

- The page changes for you only: a decoy, a blank page, a block on your exit IP or country.
- A sandbox task, a persona account or a probe is followed by a rotated backend, a new domain,
  a banned account or a message to the persona.
- Someone contacts you, your organisation or a victim about the investigation.

Then: stop touching live infrastructure, preserve what you already hold (capture now, before it
moves), record the change with its UTC time as an observation, switch to passive sources, rotate
the egress, and tell whoever leads the case.

## If something leaked

1. **Name it.** Your real IP (check the egress report), a real identity tied to a persona, case
   data in a public sandbox task, a victim's data shared outside the case, a key or token.
2. **Contain it.** Retire the persona, rotate the proxy, withdraw the sandbox task and confirm
   with `bp_anyrun.py verify-privacy <uuid>`, rotate any exposed key through `/apikeys`.
3. **Assume the infrastructure is tipped.** Capture and archive what is still up.
4. **Record it** in the case notes and custody log. Never delete logs or evidence to hide a
   mistake; the record is what keeps the case usable.
5. **Tell the people affected.** The case lead, and the victims or data-protection contact when
   their data left the case.

## After the case

- [ ] Share outward only redacted products (`/redact`; never ship the redaction map).
- [ ] Retire personas and burner inboxes used for the case; do not reuse them on another case.
- [ ] Keep the case store, custody log and anchors under your retention rules, not on a shared
      or synced drive.
