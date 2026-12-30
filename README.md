# Instagram dashboard

Updates itself several times a day through GitHub Actions, started from the office laptop with GitHub's own schedule as a backup, and is hosted on GitHub Pages. The data and pictures are encrypted,
so the page shows nothing without the passcode.

## Secrets (Settings > Secrets and variables > Actions)

| Name | Value |
|---|---|
| `IG_USER_ID` | The Instagram business account id |
| `IG_ACCESS_TOKEN` | The Meta key. Renew it about every 60 days |
| `APIFY_TOKEN` | The Apify key, for accounts marked `apify` |
| `ACCOUNTS` | The whole text of `accounts.csv` |
| `DASH_PASSCODE` | Locks the data and is part of the share link, at least 12 letters and numbers |

- **Share it:** open the dashboard and press Copy share link. That link opens it without a passcode, so give it only to people
  who should see it. To stop old links, change the passcode.
- **Update now:** Actions > Update dashboard > Run workflow.
- **Change the accounts:** paste the new `accounts.csv` text into `ACCOUNTS`.
- **Change the passcode:** put the current one in `DASH_OLD_PASSCODE`, the new one in `DASH_PASSCODE`, and run an update.
- **History** is in the `data` branch. Do not delete it: past follower counts cannot be read again.
