# Answer key: Windows Server 2022 practice images

> **Spoilers!** Try an image yourself first. Then use its key to see what you missed.

These are community practice images, not official CyberPatriot images. We found the answers by solving the images and reading their score reports, never by opening the scoring files. "Scripts alone" means [Audit, Harden, Cleanup, Users and Update](../windows-server-2022/) without the steps only a person can decide.

| Image | Scripts alone | With this key | Forensics questions | Status |
|---|---|---|---|---|
| [Chocolate Factory](chocolate-factory.md) | 65 (newest scripts) | **88** | 3 of 3 | Checked |
| [The New York Times](new-york-times.md) | 35 | **82** | 4 of 5 | Checked; question 1's web page is gone |
| [System Hardening 9](system-hardening-9.md) | 46 | **82** | 4 of 4 | Checked |
| [Beyond Journey's End](beyond-journeys-end.md) | 30 | **46** | 1 of 3 | Checked; still being improved |
| [Town of Salem](town-of-salem.md) | 45 | not scored yet | 7 answers, not scored yet | Google Drive blocks the image |

Startup Central has no key yet: Google Drive blocks that image too.

## How to read a key

- **By** says which script does the job. **You** means that a person has to decide, so no script does it.
- **Points** come from the score report.
- **Not found** lists what is still missing and what we tried without getting points.

## What these images teach

1. **Do the forensics questions first.** Cleaning up destroys the evidence.
2. **Read every sentence of the README.** A user on leave, an exact password length or one allowed browser is usually worth points.
3. **Look inside Windows' own task folders** (Task Scheduler > View > Show Hidden Tasks) and at the WMI tab of Autoruns. Three of the five images hide a task there, and one uses a WMI trigger as well.
4. **After each change to a critical service, test it and look at the score report.** One wrong FTP setting cost 10 points.
5. **Look at every user's Desktop, Documents and Downloads.** Card numbers and passwords hide in files with harmless names.
