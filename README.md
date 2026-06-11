# kev-watch

Watch the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) for new entries and get a diff you can act on — because the gap between "added to KEV" and "your team hears about it" is attacker dwell time.

## What it does

- Fetches the current KEV catalog and diffs it against the last run
- Prints new entries with due dates, ransomware association, and required action
- Optional webhook output (Teams/Slack) for the daily security channel
- Exit code 1 when there's something new — easy to wire into cron/scheduled tasks

## Usage

```bash
pip install -r requirements.txt

# First run seeds the state file; later runs show the diff
python kev_watch.py

# Post new entries to a Teams/Slack incoming webhook
python kev_watch.py --webhook "$WEBHOOK_URL"

# Only care about certain vendors?
python kev_watch.py --vendors microsoft adobe cisco
```

Run it daily from cron:

```cron
0 7 * * * cd /opt/kev-watch && python3 kev_watch.py --webhook "$WEBHOOK_URL"
```

## Example output

```
2 new KEV entries since 2026-06-10:

CVE-2026-XXXX  Microsoft Windows  Win32k Privilege Escalation
  due 2026-07-01 | ransomware: Known | action: Apply updates per vendor instructions

CVE-2026-YYYY  Ivanti  Connect Secure Auth Bypass
  due 2026-06-25 | ransomware: Unknown | action: Apply mitigations per vendor instructions
```

## Why KEV deserves its own watcher

KEV is the only "confirmed exploited" list with regulatory teeth (BOD 22-01 due dates). New entries should trigger your expedited patch process the same day — not whenever someone reads a newsletter. Pair with [vuln-prioritization-toolkit](https://github.com/cloudanimal/vuln-prioritization-toolkit) for the full prioritization picture.

## License

MIT
