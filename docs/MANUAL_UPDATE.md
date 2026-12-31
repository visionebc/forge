<!-- group: User manual -->
<!-- screen: settings/update.html -->
# Software update

Installs a newer version of FORGE from the browser. It works the same if FORGE runs in Docker or directly on a server; only the name of the file changes.

> **Where to find it:** Settings › System › Software update.  
> **Who can use it:** administrators.

![The page of the software update](../static/manual/set_update.webp)

1. The version that is running now.
2. The update service. It must say **active**.
3. Choose the file of the new version here.
4. What FORGE checked in that file. Every line must be green.
5. **Apply** installs it.
6. Every update that was made, and how it ended.

## Update FORGE, step by step

1. Get the file of the new version:
   - FORGE in Docker: `forge-docker-….tar`
   - FORGE directly on a server: `forge-update-….tar.gz`
2. Click **Choose file**, pick it, and click **Upload & check**. The file is large, so this can take a few minutes.
3. Read the checks. All of them must be green.
4. Click **Apply** and confirm.
5. Wait and leave the page open. It shows each step. FORGE is away for about a minute while it restarts.
6. The page says *Done* with the number of the new version.

You do not have to make a backup first: the update saves the database before it changes anything. If the new version does not start, FORGE goes back to the old one by itself.

## If something goes wrong

- **A check says that the signature is not valid.** Do not install the file. Download it again from the official source.
- **The update service says *not installed*.** Somebody with access to the server has to run `sudo ./setup.sh` once in the folder of FORGE. The page shows the command.
- **The upload stops with error 413.** A proxy in front of FORGE does not let large files through. Ask whoever manages it to allow 512 MB.
- **It says *rolled back (recovered)*.** The new version did not start and the old one is working again. Open **log** in *Recent updates* and send it to support.
