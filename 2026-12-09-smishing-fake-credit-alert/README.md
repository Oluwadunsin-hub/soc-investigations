# Incident Report: Fake Credit Alert SMS Leading to an Online Casino Funnel

**Analyst:** Ojo Joseph Oluwadunsin (@JosephOjoCyber)

**Date:** 2026-12-09

**Category:** Smishing (SMS phishing) with cloaked landing page

**Verdict:** Malicious lure (high confidence). Final monetization flow not tested.

**Tools:** VirusTotal, urlscan.io, isolated VirtualBox VM (Firefox DevTools, curl, dig)

---

## 1. Summary

An unsolicited SMS from sender ID `WinZroNG` imitated a bank credit alert ("Received NGN 360,444") and pushed a shortened link. The link chain ends on `www[.]cetgel[.]com`, a domain registered 9 days earlier, which serves a slot-game site called **Lucky Spin** and offers a "gift pack" of NGN 1,000 to NGN 7,500.

Public scanners were blocked by Cloudflare. A Nigerian IP with an Android user agent received the real page. The page is therefore cloaked from scanners, and a clean or empty scan result should not be trusted.

## 2. The Lure

<img src="images/01-sms-lure.png" width="300" alt="SMS lure with account digits hidden">

```
Account:234****3340 Received: NGN.360,444 Days Position-Dtd:9/12,2026 FA BAL
Bal:NGN.620,771. Click to view: hxxps://bit[.]ly/4CW0IFo?40
```

- **Greed and curiosity:** an unexpected deposit makes the target click.
- **Fake authority:** bank-style wording and a masked account number.
- **Forced click:** the only way to "view" the alert is the link.

## 3. Redirect Chain

![VirusTotal detections](images/03-virustotal-detections.png)

![urlscan.io Cloudflare block page](images/04-urlscan-blocked.png)

```
bit[.]ly/4CW0IFo?40
  -> e7af[.]com/sms/MmJdrn        (HTTP 302)
  -> www[.]cetgel[.]com/?sr=vip04
  -> www[.]cetgel[.]com/?sr=vip04#/?game=Iframe   (after tapping the gift)
```

The `sr=vip04` parameter looks like a campaign or source tag (inference).

## 4. Evidence

| Source | Finding |
|---|---|
| VirusTotal (14:12 UTC) | 1/93 Phishing (Gridinsoft), 1 Suspicious (AILabs). `e7af[.]com` returned 403 "Access Denied" |
| urlscan.io (scanned from Austria) | Cloudflare block page "Sorry, you have been blocked". No verdict. Domain created 2026-11-30 |
| Isolated VM (Nigerian IP, Android 14 UA) | Page loaded normally, HTTP 200 |
| curl (Android UA, 14:58 UTC) | HTTP 200, `server: cloudflare`, `x-powered-by: PHP/8.3`, `cache-control: no-store` |
| DNS | `cetgel[.]com` resolves to Cloudflare IPs `172.67.129.201` and `104.21.2.231` |
| TLS certificate | Let's Encrypt (YE2), Domain Validation, valid 2026-11-30 to 2027-02-28, wildcard SAN `*.cetgel[.]com`. Chain: YE2, Root YE, ISRG Root X2 |

A valid HTTPS certificate only proves domain control. It says nothing about trust.

## 5. Page Behavior

<img src="images/05-landing-gift-pack.png" width="300" alt="Lucky Spin gift pack landing page">

- HTML title is "Welcome". The tab shows "Lucky Spin".
- Landing text: "CONGRATULATIONS ... gift pack ... random reward NGN 1,000 to NGN 7,500" with a gift box to tap.
- After the tap: a tiger-themed slot ("Win up to 2500x") with a demo balance of NGN 2,345 and a NGN 50 bet. The game folder is named `fortunetiger`.
- Network after play: 257 requests, about 20 MB.
- Thumbnail file names mimic well-known commercial slot titles (Sweet Bonanza, Big Bass, Super Ace, Fortune Gems, Mahjong Ways 2, Wild Bounty Showdown, Sugar Rush 1000).

## 6. Infrastructure Map

![Network tab showing backend API calls](images/06-network-api-calls.png)

![Debugger file tree showing game and asset hosts](images/07-debugger-sources.png)

| Domain | Role |
|---|---|
| `www[.]cetgel[.]com` | Front end (webpack-style bundles `chunk-vendors`, `app`), tracking |
| `www[.]mvwhp[.]club` | Backend API. Endpoints seen: `login`, `saveLog`, `listGame`, `checkInGame`, `getTaskProcess`, `getUnreportedRecords`, `accountInfo` (CORS preflight then POST, JSON) |
| `ng[.]resourcespace[.]store` | Game host. Cocos2d engine, tokenized URL with `region=NG_700` |
| `icecream9[.]xyz` | Slot thumbnail images |
| `e7af[.]com` | Redirector (SMS tracking path). Registered 2024-12-19 |
| `static[.]cloudflareinsights[.]com` | Cloudflare analytics beacon |
| `www[.]googletagmanager[.]com` | Google Tag Manager container `GTM-M3NJ7PPM` |

The game URL carries a per-session token. It is not recorded here.

## 7. Registration Data (WHOIS)

![WHOIS output for the five domains](images/08-whois-output.png)

| Domain | Role | Created (UTC) | Expires | Registrar | Name servers |
|---|---|---|---|---|---|
| `cetgel[.]com` | Front end | 2026-11-30 02:43 | 2027-11-30 | Cloudflare, Inc. | rajeev, rita (.ns.cloudflare.com) |
| `mvwhp[.]club` | API backend | 2026-11-05 09:27 | 2027-11-05 | NameSilo, LLC | ns1, ns2, ns3 (.dnsowl.com) |
| `resourcespace[.]store` | Game host | 2026-03-13 03:09 | 2027-03-13 | Hostinger operations, UAB | rajeev, rita (.ns.cloudflare.com) |
| `icecream9[.]xyz` | Images | 2026-01-07 03:28 | 2028-01-07 | Dynadot Inc | rajeev, rita (.ns.cloudflare.com) |
| `e7af[.]com` | Redirector | 2024-12-19 19:36 | 2026-12-19 | Xiamen 35.com Information Co., Ltd. | ns1, ns2 (.judns.com) |

Registration order: `e7af[.]com` (2024-12), `icecream9[.]xyz` (2026-01), `resourcespace[.]store` (2026-03), `mvwhp[.]club` (2026-11-05), `cetgel[.]com` (2026-11-30), SMS (2026-12-09).

**Findings**

1. **Shared Cloudflare name-server pair.** `cetgel[.]com`, `resourcespace[.]store` and `icecream9[.]xyz` use the same pair (rajeev, rita) although they sit at three different registrars. This points to one Cloudflare account running the front end, game host and image host. Pairs are assigned per account but can repeat across accounts, so this is a strong pivot, not proof.
2. **Disposable front door.** The game host and image host are 6 to 11 months older than `cetgel[.]com`, which was registered 9 days before the SMS. The operator appears to rotate the front domain and keep the platform.
3. **Separate API backend.** `mvwhp[.]club` (NameSilo, dnsowl name servers) is outside that cluster and may serve other front ends.
4. **Separate redirector.** `e7af[.]com` uses a Chinese registrar and DNS provider and expires on 2026-12-19. The urlscan "5yr old" label does not match WHOIS (about 2 years). Together with the script that redirects Chinese-language browsers, the ecosystem may be Chinese-speaking. This is circumstantial and not attribution.
5. **Certificate timing.** WHOIS creation is 02:43:56 UTC and the certificate was logged at 02:46:01 UTC, about 2 minutes later (urlscan displayed creation one hour late). An apex plus wildcard ECDSA certificate issued that fast is likely Cloudflare automatic TLS, so it says little about the operator.
6. **Recent changes.** The registrar record of `cetgel[.]com` changed on 2026-12-11 and `icecream9[.]xyz` on 2026-12-13, after the scans. The reason is unknown.

## 8. Cloaking and Guardrails

![curl output showing the Chinese-language redirect script](images/09-curl-zh-redirect.png)

1. **Cloudflare filtering:** scanner locations (VirusTotal, urlscan from Austria) are blocked. A Nigerian mobile visitor gets the page.
2. **Language check:** an inline script reads `navigator.languages` and redirects Chinese-language browsers to `403.html`.
3. **Region tagging:** the game host path uses `NG_700` and the assets host starts with `ng.`, so the platform is configured for Nigerian visitors.
4. **Automatic session calls:** right after the tap, the page called `login`, `saveLog`, `listGame`, `checkInGame`, `getTaskProcess` and `accountInfo` on `mvwhp[.]club`. This suggests a guest or auto-created session (inference, not confirmed).

## 9. Indicators of Compromise (defanged)

**URLs and domains**
- `hxxps://bit[.]ly/4CW0IFo?40`
- `hxxps://e7af[.]com/sms/MmJdrn`
- `hxxps://www[.]cetgel[.]com/?sr=vip04`
- `cetgel[.]com`, `e7af[.]com`, `mvwhp[.]club`, `resourcespace[.]store`, `icecream9[.]xyz`

**IPs (Cloudflare, shared, low attribution value)**
- `172.67.129.201`, `104.21.2.231`, `188.114.97.3`, `172.67.72.118`

**Other pivots**
- SMS sender ID: `WinZroNG`
- GTM container: `GTM-M3NJ7PPM`
- Cloudflare name-server pair `rajeev` / `rita` (shared by `cetgel[.]com`, `resourcespace[.]store`, `icecream9[.]xyz`)
- Certificate serial: `05:42:30:07:F0:A8:1A:6F:62:EC:E2:EC:0C:BF:A6:D4:BA:01`
- Certificate SHA-1: `2B:18:CC:3E:A4:93:6C:A7:A0:18:8F:15:EC:F6:17:47:07:A7:23:98`
- Build files: `chunk-vendors.cf1e93b2.js`, `app.df3dffd0.js`, `cocos2d-js-min.44718.js`

## 10. MITRE ATT&CK

- **T1566.002:** Phishing, Spearphishing Link
- **T1660:** Phishing (Mobile)
- **T1583.001:** Acquire Infrastructure, Domains
- **T1480:** Execution Guardrails (geo and scanner cloaking)

## 11. Assessment

- **High confidence:** the SMS is a deceptive lure and the landing site is built to hide from scanners.
- **Medium confidence:** the goal is to move victims into a gambling platform and collect deposits, not only bank logins.
- **Medium confidence:** the front end, game host and image host are run from one Cloudflare account (shared name servers).
- **Not tested:** account registration, deposit and payment pages, any app download, and the live behavior behind the demo.

## 12. Method and Safety

- Dedicated VM on NAT only, clipboard and drag-and-drop disabled, snapshot taken before analysis.
- Mobile user agent set in Firefox Responsive Design Mode. Passive checks with `dig` and `curl`.
- The gift pack was tapped once. No personal or financial data was entered.
- VM restored to the clean snapshot after analysis.

## 13. Recommendations

- Treat any credit alert that asks for a link click as fake. Check the bank's official app.
- Expand shortened links in a sandbox, not on a phone.
- Do not rely on a low VirusTotal score for a brand-new URL.
- If a link was opened and details were entered, contact the bank and change credentials immediately.

## 14. Reporting and Takedown

| Date | Recipient | Subject | Reference | Status |
|---|---|---|---|---|
| 2026-12-14 | Cloudflare abuse (Phishing) | `www[.]cetgel[.]com` | Report ID `cc43fdb266351966` | No abusive content found (2026-12-15). Follow-up with evidence sent |
| 2026-12-14 | Cloudflare abuse (Phishing) | `e7af[.]com/sms/MmJdrn` | Report ID `6988394518dee708` | No abusive content found (2026-12-15). Follow-up with curl evidence sent |
| 2026-12-14 | Bitly Trust and Safety | `bit[.]ly/4CW0IFo?40` | Ticket `#2589582` | Submitted, under review |

- Cloudflare reports were filed without sharing the reporter's name or contact details with the host or site owner.
- **VirusTotal recheck (2026-12-14):** the `bit[.]ly` link still shows Gridinsoft Phishing and AILabs Suspicious. `cetgel[.]com` and `e7af[.]com` show no vendor flags. No change after 5 days, consistent with cloaking and low coverage.
- **Redirector check (2026-12-15 07:14 GMT, Nigerian IP, Android user agent):** `e7af[.]com/sms/MmJdrn` returned HTTP 302 to `www[.]cetgel[.]com/?sr=vip04`, which returned HTTP 200. The campaign was still live 6 days after the SMS.
## 15. Next Steps

- Search urlscan.io and VirusTotal for other sites that contact `mvwhp[.]club` or use `GTM-M3NJ7PPM`, to find sister front ends.
- Report `cetgel[.]com` to Google Safe Browsing. Cloudflare and Bitly reports are covered in section 14.
- Submit the new domains to VirusTotal and urlscan.io.
- Re-check VirusTotal detections, the Cloudflare cases and the Bitly link status in 48 hours.
- Re-check `e7af[.]com` after 2026-12-19 to see whether it is renewed or lapses.

## 16. Lessons Learned

- Cloaking means a blocked scan is evidence, not an empty result.
- Scan from a realistic victim profile (country, mobile user agent) inside an isolated lab.
- Follow the full domain chain. The landing, API, asset and image hosts were four different domains.
- Cloaked redirectors can pass a provider's review. Report the final destination and the link shortener as well, and include reproducible curl evidence.

---

*Mentored through MOBA Cybersafety Academy.*
