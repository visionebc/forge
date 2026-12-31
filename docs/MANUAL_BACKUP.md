<!-- group: User manual -->
<!-- screen: settings/backup.html -->
# Backup

Makes one encrypted file with everything you need to build this FORGE again if the server is lost. Do it now, before you need it.

> **Where to find it:** Settings › System › Backup.  
> **Who can use it:** administrators.

![The backup page](../static/manual/set_backup.webp)

1. **Passphrase.** Without it nobody can open the backup, not even you.
2. **Backed up by SATOM.** Automatic copies.
3. **Last backup**, and the button to make one now.

## The first time

1. Write a long **Passphrase** and save it in the password safe of your company, **not** in FORGE.
2. Click **Create and download now** and keep the file on another computer.

## Automatic copies

If you use SATOM, tick **Allow SATOM to back up this server** and click **Save**. Then switch on the schedule in SATOM, in *Settings › Source of Truth & Backup*.

## Restore

On a new installation of FORGE:

1. Open the file with your passphrase: `FORGE_BACKUP_PASSPHRASE=… forge backup-decrypt file.tar.gz.enc forge-backup.tar.gz`
2. Restore it: `scripts/restore.sh forge-backup.tar.gz`
3. Create a new [signing key](MANUAL_SIGNING.md), because the old one is not in the backup on purpose.

Try a restore once a year on a test server. A backup that nobody has tried is only a hope.
