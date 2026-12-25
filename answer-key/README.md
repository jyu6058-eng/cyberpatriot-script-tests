# Answer key: Windows Server 2022 practice images

> **Spoilers!** Try an image yourself first. Then use its key to see what you missed.

These are community practice images, not official CyberPatriot images. We solved them first and read their score reports. For the items that were still missing we then opened the images' own scoring lists; those are marked "from the list". "Scripts alone" means [Audit, Harden, Cleanup, Users and Update](../windows-server-2022/) without the steps only a person can decide.

| Image | Scripts alone | Tested so far | Points in this key | Status |
|---|---|---|---|---|
| [Chocolate Factory](chocolate-factory.md) | 65 (newest scripts) | 88 | **100** | Complete; last items are being tested |
| [The New York Times](new-york-times.md) | 35 | 82 | **100** | Complete; last items not tested, Google Drive blocks the image |
| [System Hardening 9](system-hardening-9.md) | 46 | 82 | **100** | Complete; last items are being tested |
| [Beyond Journey's End](beyond-journeys-end.md) | 30 | 46 | **100** | Complete; last items are being tested |
| [Town of Salem](town-of-salem.md) | 45 | 45 | not known | Google Drive blocks the image |

Startup Central has no key yet: Google Drive blocks that image too.

## How to read a key

- **By** says which script does the job. **You** means that a person has to decide, so no script does it.
- **Points** come from the score report or from the scoring list.
- **From the list** means that we did not find the item ourselves.
- **Checks with a mistake** shows items where the image asks for something wrong. Learn the real fix, not what the image wants.

## What these images teach

1. **Do the forensics questions first.** Cleaning up destroys the evidence.
2. **Read every sentence of the README.** A user on leave, an exact password length or one allowed browser is usually worth points.
3. **Look inside Windows' own task folders** (Task Scheduler > View > Show Hidden Tasks) and at the WMI tab of Autoruns. Three of the five images hide a task there, and one uses a WMI trigger as well.
4. **After each change to a critical service, test it and look at the score report.** One wrong FTP setting cost 10 points.
5. **Look at every user's Desktop, Documents and Downloads.** Card numbers and passwords hide in files with harmless names.
