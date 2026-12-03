# Docs for rode0day development

Conventions for rode0days:
* Lava databases will be stored on pompeii named `target_rode0day[date]`, for instance `libjpeg_rode0day1809`
* Backups of lava databases will be stored on the NAS in `/nas/rode0day/[rode0day-name]/[target-name]-db` (`/nas/rode0day/rode0day1809/libjpeg-db`)
* Lava-generated corpus directories will be stored on the NAS in `/nas/rode0day/[rode0day-name]/[corpus-name]` (`/nas/rode0day/rode0day1809/libjpeg-corpus-XXX-YYY/`)


Instructions for generating competition:
1. Identify targets, build configs, run `lava` to mine and sanitize the project
2. Create directory `~/rode0day/[date]`
3. Run `lava-competition -p TARGET --output-dir ~/rode0day/[date]/[challenge-short-name] -m 200`
4. Examine the generated public/private corpus and rerun if its yield or artifacts are unsuitable
5. Use `private/manifest.json` as the answer key and challenge metadata; it supersedes `info.yaml`
6. Backup the corpus directory onto the NAS

For binary challenges:
6. Build challenge and libraries
7. Strip symbols from everything
8. Test bugs
9. Create directory ~/rode0day/[date]/[challenge-short-name]/ with lava-install, lava-install-internal, and src dirs


For source challenges:
6. Make a backup copy of the original src directory
7. Run `~/lava/scripts/replace_macros.py *.c` to strip LAVALOGGING macros from all files in src and libs
8. Create directory ~/rode0day/[date]/[challenge-short-name]/ with src+makefile, lava-install-internal, lava-install, and original src


10. When all challenges have been collected, create ~/rode0day/[date]-public
11. In the public directory, remove secret information (lava-install-internal, private src dirs)
12. Tar public directory, scp to rode0day server
13. Update DB on rode0day server to show competition details, select random string for tarball filepath
14. Put the tarball in the static directory with the random name


Now you must set up grading on the server:
15. SCP the private rodeo directory to rodeo server
16. Place all the lava-install-internal directories into /opt/web/challenges/[rode0 shortname]/[challenge name]
17. Update DB with paths to all directories, challenge IDs and how each challenge is run

Instructions for data-release after a rode0day:
1. Find original source
2. Collect all saved uploads
2. Dump database for stats on submission times by each team
