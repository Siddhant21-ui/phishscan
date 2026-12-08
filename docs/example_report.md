# PhishScan report — phishing_lookalike.eml

| | |
|---|---|
| **Subject** | Your account has been limited - action required |
| **From** | "PayPal Service" <service@paypa1-secure.com> |
| **Verdict** | **PHISHING** |
| **Risk score** | 100/100 |

## 1. Sender identity

- ❌ **Lookalike sender domain** `HIGH`  
  `paypa1-secure.com 'paypa1' imitates 'paypal' with look-alike characters`
- ❌ **Reply-To mismatch** `HIGH`  
  `Replies go to paypal.recovery.team@gmail.com, not paypa1-secure.com`
- ⚠ **Display name claims to be Paypal** `MEDIUM`  
  `'PayPal Service' but sent from paypa1-secure.com (service@paypa1-secure.com)`
- ℹ **From** `INFO`  
  `"PayPal Service" <service@paypa1-secure.com>`

## 2. Authentication (SPF / DKIM / DMARC)

- ⚠ **Possible forged Authentication-Results header** `MEDIUM`  
  `A lower header from 'paypal.com' claims dmarc=pass; your server did not`
- ⚠ **DMARC none** `LOW`  
  `Domain publishes no DMARC policy; header.from=paypa1-secure.com`
- ℹ **Verdict source** `INFO`  
  `mx.google.com (topmost header)`
- ✅ **SPF pass** `OK`  
  `smtp.mailfrom=bounce@paypa1-secure.com`
- ✅ **DKIM pass** `OK`  
  `header.i=@paypa1-secure.com`

## 3. Delivery path

- ℹ **Hops recorded** `INFO`  
  `3 Received header(s)`
- ℹ **Originating IP** `INFO`  
  `198.51.100.77 — check its owner and reputation (e.g. AbuseIPDB)`

## 4. Links

- ❌ **Link text and destination don't match** `HIGH`  
  `Shows 'hxxps://www[.]paypal[.]com/signin' but goes to hxxp://203[.]0[.]113[.]45/paypal/login`
- ❌ **Link points to a raw IP address** `HIGH`  
  `hxxp://203[.]0[.]113[.]45/paypal/login`
- ⚠ **Shortened link hides the destination** `MEDIUM`  
  `hxxps://bit[.]ly/3xYzAbC`
- ℹ **Links found** `INFO`  
  `2 link(s) to 2 domain(s): 203[.]0[.]113[.]45, bit[.]ly`

## 5. Attachments

- ✅ **No attachments** `OK`

## 6. Content

- ⚠ **Pressure combined with a credential request** `MEDIUM`  
  `Classic phishing pattern: rush the reader, then ask for secrets`
- ⚠ **Urgency / pressure** `LOW`  
  `"within 24 hours", "suspended", "unusual activity", "account has been limited"`
- ⚠ **Requests credentials or personal data** `LOW`  
  `"verify your identity"`
- ⚠ **Generic greeting** `LOW`  
  `"dear customer"`

## Next steps

- Do not click links, open attachments or reply
- Report it to your security team / use the mail client's 'Report phishing' button
- Block the sender domain and any linked domains or IPs
- Search other mailboxes for the same sender or subject and remove copies
- If anyone clicked or entered credentials: reset passwords and check sign-in logs

> SPF/DKIM/DMARC passing only proves WHERE mail came from, not that the sender is trustworthy. PhishScan is heuristic triage — confirm before acting.
