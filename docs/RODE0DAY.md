# Docs for rode0day development

Conventions for rode0days:
* Lava databases will be stored on pompeii named `target_rode0day[date]`, for instance `libjpeg_rode0day1809`
* Backups of lava databases will be stored on the NAS in `/nas/rode0day/[rode0day-name]/[target-name]-db` (`/nas/rode0day/rode0day1809/libjpeg-db`)
* Lava-generated corpus directories will be stored on the NAS in `/nas/rode0day/[rode0day-name]/[corpus-name]` (`/nas/rode0day/rode0day1809/libjpeg-corpus-XXX-YYY/`)


## Offline corpus generation

1. Configure the target, run `lava` through taint/mining, and sanitize if needed.
2. Generate an offline challenge. The default destination is
   `~/rode0day/YYYY-MM-DD/TARGET`; use `--output-dir` to choose another new path:

   ```sh
   lava-competition -p TARGET --min-validated 50
   ```

   All eligible candidates are considered by default. `--batch-size N` optionally
   caps each validation round, and `--max-attempts` bounds refill/reinjection.
   The default attack-point policy keeps at most one bug per normalized source
   file and line. The default types are `ptr_add,rel_write,ret_buffer`; opt in
   to chaff types with `--bugtypes`, for example
   `--bugtypes ptr_add,chaff_stack_const,chaff_divzero`. `chaff_stack_unused`
   requires `force_div_zero`, which competition rejects because it substitutes
   debug traps for real payloads. `chaff_heap_const` is retained for historical
   reasons, but is a WIP with an unreliable payload and may not crash.
   `--bug-ids '[12,34]'` selects an explicit set.
3. Review the generated directory:
   - `manifest.json` records validated bug answers and replay evidence.
   - `crashes/<bug-id>` contains only validated crashing inputs.
   - `inputs/` preserves the original seed names and directory structure.
   - `build.sh [public|private|all]` rebuilds the public non-logging or private
     logging-enabled variant. The package-level scripts and build recipes are
     also included in each archive.
   - `<TARGET>-public.tar.gz` and `<TARGET>-private.tar.gz` contain only their
     respective final build/source trees. The public archive excludes bug IDs
     and answer inputs; the private archive includes `manifest.json` and
     `answer-key.json`.
4. To check a generated answer or a FuzzBench input against the internal
   logging binary:

   ```sh
   lava-grade-competition public/challenge.json private/lava-install INPUT \
     --manifest private/manifest.json
   ```

   Omit `--manifest` when grading an arbitrary fuzzer input by its LAVALOG ID.
5. Archive or back up the completed corpus as appropriate.

The historical Rode0day web-server upload, database configuration, and
submission/grading service steps are intentionally out of scope while no server
is available. Source stripping, paired builds, seed replay, and final crash
validation happen locally during generation.

Instructions for data-release after a rode0day:
1. Find original source
2. Collect all saved uploads
2. Dump database for stats on submission times by each team
