# FuzzBench sources, standalone builds, and inputs

Follow the pinned [FuzzBench checkout](https://github.com/google/fuzzbench/tree/3234e151d70f6093272a9b4155e68ee57faf986c)
when choosing the source revision, harness, feature flags and seed rule. Each
benchmark's `benchmark.yaml`, `Dockerfile` and `build.sh` explain those choices.
The commands below translate those recipes into ordinary native builds.
Each target has two subsections: `target_bins` for source/build provenance, and
`target_configs` for seed provenance/preparation. Seed commands use a separate
staging directory when you want to inspect a corpus separately. The existing
`openssl`, `sqlite`, `libxml2`, and `libpng` JSONs now select these harnesses.

Source helpers inherit `SourcePreparation`; seed helpers inherit `SeedPreparation`
from [pyroclastic.targets](../python/src/pyroclastic/targets/). Review those shared
classes once, then each local script's pins and overrides. Run the helpers in
the matching installed LAVA environment; they never import sibling configurations.

| Target / version | Raw upstream download → filename in `target_bins/` | FuzzBench recipe | Installed executable under `lava-install/` |
|---|---|---|---|
| OpenSSL `3.0.0-dev` | [b0593c0 source](https://github.com/openssl/openssl/archive/b0593c086dd303af31dc1e30233149978dd613c4.tar.gz) → `openssl-fuzzbench-b0593c0.tar.gz` | [openssl_x509](https://github.com/google/fuzzbench/tree/3234e151d70f6093272a9b4155e68ee57faf986c/benchmarks/openssl_x509) | `bin/x509-test` |
| SQLite `3.33.0` snapshot | [c78cbf2 source](https://sqlite.org/src/tarball/sqlite.tar.gz?r=c78cbf2e86850cc6) → `sqlite-fuzzbench-c78cbf2e86850cc6.tar.gz` | [sqlite3_ossfuzz](https://github.com/google/fuzzbench/tree/3234e151d70f6093272a9b4155e68ee57faf986c/benchmarks/sqlite3_ossfuzz) | `bin/ossfuzz` |
| libxml2 `2.11.0` snapshot | [c7260a4 source](https://github.com/GNOME/libxml2/archive/c7260a47f19e01f4f663b6a56fbdc2dafd8a6e7e.tar.gz) → `libxml2-fuzzbench-c7260a4.tar.gz` | [libxml2_xml](https://github.com/google/fuzzbench/tree/3234e151d70f6093272a9b4155e68ee57faf986c/benchmarks/libxml2_xml) | `bin/xml` |
| libpng `1.6.40.git` | [cd0ea2a source](https://github.com/glennrp/libpng/archive/cd0ea2a7f53b603d3d9b5b891c779c430047b39a.tar.gz) → `libpng-fuzzbench-cd0ea2a.tar.gz` | [libpng_libpng_read_fuzzer](https://github.com/google/fuzzbench/tree/3234e151d70f6093272a9b4155e68ee57faf986c/benchmarks/libpng_libpng_read_fuzzer) | `bin/libpng_read_fuzzer` |

## What belongs in the tarball?

**Only the downloaded upstream source.** Keep its original top-level directory;
`LavaPaths` infers that root from the tar listing. Do not bundle compiled objects,
installed libraries, a second project, or our adapter into the tarball. Extra
support files and input-fetching scripts live in `target_configs/`.

## Build through Magmalyze or collect coverage

Use the existing JSONs and the `generation_dir` from `host.json`:

```bash
cd "$HOME/lava"
source venv/bin/activate
magmalyze -p openssl --build-only
magmalyze -p sqlite --build-only
magmalyze -p libxml2 --build-only
magmalyze -p libpng --build-only
# Build with LLVM coverage instrumentation and run the prepared seed corpus:
lava-coverage -p openssl
```

Substitute any of the four names for `lava-coverage`. `--build-only` prepares,
builds, installs and copies seeds, then stops before symbolic exploration.
Installed executables are under
`<generation_dir>/<project>/<upstream-root>/lava-install/bin/`, with the copied
corpus in the adjacent `inputs/`. A regular `magmalyze -p <project>` rebuilds
and starts exploration; `--no-build` reuses an existing build. Use `--output-dir`
for generated inputs so the original corpus remains separate.

**Why any extra driver?** A fuzz callback is not a C `main`. The fuzzer normally
provides `main`, initialization and input delivery. For file-based LAVA/angr
runs, something must read the file and call that callback. OpenSSL already has
that runner (`fuzz/test-corpus.c`), so this guide uses its `x509-test` target.
SQLite, libxml2 and libpng still need the project-local `fuzzbench_driver.c` for
LAVA's one-file execution. These supply file reading and optional initialization,
not replacement harness logic. FuzzBench itself uses its engine-provided `main`
instead. OpenSSL needs no local driver; its unused copy has been removed.
The raw tarballs contain the upstream harness code, but not the fuzzing engine.
All three added runners are copied to `lava-driver/fuzzbench.c` in the extracted
source tree and compiled as `lava-driver/fuzzbench.o`. Upstream harnesses stay in
their original paths. This isolates LAVA-only code for a future export filter;
the current packager is unchanged. Before omitting the folder, any LAVA storage
definitions placed in its `main_file` must be linked from retained support code.

These are the same pinned harness workloads, with a file-based runner. They
are not historical container binaries: host compiler, optimization, sanitizers
and dependencies can differ. The seed fetchers implement the inspected default
packaging rules, not any particular experiment's evolved/custom corpus.

## Common setup to validate FuzzBench build

Run these commands once in Bash on x86-64 Ubuntu, then choose a target section.
Each section starts from a freshly unpacked upstream tree. Package dependencies
are listed per target; `clang++-14` comes with `clang-14`.

```bash
sudo apt-get update
sudo apt-get install -y build-essential clang-14 git curl ca-certificates python3
cd "$HOME/lava"
export LAVA="$PWD"
source venv/bin/activate
export CC=clang-14 CXX=clang++-14
export CFLAGS='-O0 -g -gdwarf-2 -fno-omit-frame-pointer -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION'
export CXXFLAGS="$CFLAGS"
export JOBS=8
mkdir -p "$LAVA/target_bins"
```

The commands unpack into `target_bins/` for manual work; LAVA itself later
unpacks these same tarballs into its configured work directories. For a rebuild,
use a fresh extraction directory rather than mixing previously instrumented or
configured sources. To save a source download under the intended filename, use
`curl -fL RAW_DOWNLOAD_URL -o "$LAVA/target_bins/FILENAME"`.

## OpenSSL

### target_bins: source provenance and compilation

**Source:** pin `b0593c086dd303af31dc1e30233149978dd613c4`. FuzzBench's Dockerfile
initially clones 3.0.7, but its later YAML-driven checkout selects this older
revision. **The downloaded OpenSSL tarball already contains all three files:**

- `fuzz/x509.c` defines the harness callbacks `FuzzerInitialize` and
  `FuzzerTestOneInput`.
- `fuzz/test-corpus.c` is OpenSSL's own file-reading `main`, which calls those
  callbacks. It is not a file supplied by FuzzBench.
- `fuzz/driver.c` is OpenSSL's fuzz-engine adapter; its `LLVMFuzzerInitialize` and
  `LLVMFuzzerTestOneInput` wrappers call those same callbacks in `x509.c`.
  With libFuzzer, the engine supplies `main`; the `main` in `driver.c` is AFL-only.

No extra C source or dictionary is required to replay files.

**Reviewer check:** [benchmark.yaml](https://github.com/google/fuzzbench/blob/3234e151d70f6093272a9b4155e68ee57faf986c/benchmarks/openssl_x509/benchmark.yaml)
names this revision. The later, generic
[benchmark-builder Dockerfile](https://github.com/google/fuzzbench/blob/3234e151d70f6093272a9b4155e68ee57faf986c/docker/benchmark-builder/Dockerfile#L58-L66)
copies that YAML into the image, reads its `commit:` value into `CHECKOUT_COMMIT`,
and passes it to
[checkout_commit.py](https://github.com/google/fuzzbench/blob/3234e151d70f6093272a9b4155e68ee57faf986c/docker/benchmark-builder/checkout_commit.py).
The script fetches the missing history if the clone is shallow, then runs
`git checkout -f b0593c086dd303af31dc1e30233149978dd613c4` in the cloned OpenSSL
repository. This happens **before `fuzzer_build` runs the project's `build.sh`**,
so 3.0.7 is only the initial checkout, not the revision ultimately compiled.
Upstream
[fuzz/build.info](https://github.com/openssl/openssl/blob/b0593c086dd303af31dc1e30233149978dd613c4/fuzz/build.info)
defines `x509-test` from `x509.c` and `test-corpus.c`. The downloaded archive
is saved unchanged under the filename shown below.

```bash
sudo apt-get install -y perl
cd "$LAVA/target_bins"
curl -fL https://github.com/openssl/openssl/archive/b0593c086dd303af31dc1e30233149978dd613c4.tar.gz \
  -o openssl-fuzzbench-b0593c0.tar.gz
tar xzf openssl-fuzzbench-b0593c0.tar.gz
cd openssl-b0593c086dd303af31dc1e30233149978dd613c4
# Flags from pinned build.sh, minus the engine library/MSan-only no-asm; openssl.json splits them into configure + build_flags and adds --prefix.
./config --debug enable-fuzz-libfuzzer -DPEDANTIC -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION no-shared enable-tls1_3 enable-rc5 enable-md2 enable-ec_nistp_64_gcc_128 enable-ssl3 enable-ssl3-method enable-nextprotoneg enable-weak-ssl-ciphers $CFLAGS -fno-sanitize=alignment
# OpenSSL's Makefile defines build_generated from GENERATED_MANDATORY; openssl.json runs this as pre_make.
make -j"$JOBS" build_generated
# Narrow build.sh's all-target make: build.info links x509.c + test-corpus.c, not driver.c; JSON's make also passes LDFLAGS.
make -j"$JOBS" fuzz/x509-test LDCMD="$CXX $CXXFLAGS"
# Replay any input file:
# ./fuzz/x509-test /absolute/path/to/input
```

We build only the upstream file runner, so no fuzzing-engine archive is needed.
The input format is DER bytes, including malformed DER; the PEM-oriented
`openssl x509` CLI is a different workload.

LAVA's equivalent source checks/setup (see `ensure_archive` and
`setup_project` docstrings; no seeds or compilation):

```bash
python3 "$LAVA/target_configs/openssl/fuzzbench_prepare.py" --tarfile "$LAVA/target_bins/openssl-fuzzbench-b0593c0.tar.gz"
python3 "$LAVA/target_configs/openssl/fuzzbench_prepare.py" --setup-tree "$LAVA/target_bins/openssl-b0593c086dd303af31dc1e30233149978dd613c4"
```

### target_configs: seed provenance and preparation

**Seeds:** `fuzz/corpora/x509/*` at the same pin: 2,241 unique inputs. GitHub
archives omit this directory via `export-ignore`. If absent, the input script
fetches the exact pinned Git corpus into a temporary directory, copies the
inputs and removes the temporary checkout. It does not use today's corpus.

**Reviewer check:** FuzzBench's pinned
[build.sh](https://github.com/google/fuzzbench/blob/3234e151d70f6093272a9b4155e68ee57faf986c/benchmarks/openssl_x509/build.sh)
zips `fuzz/corpora/${fuzzer}/*`; `fuzzer=x509` gives exactly this directory.
Our [fuzzbench_inputs.py](../target_configs/openssl/fuzzbench_inputs.py) selects it at
the same Git revision. Its absence from an archive is explained by upstream
[.gitattributes](https://github.com/openssl/openssl/blob/b0593c086dd303af31dc1e30233149978dd613c4/.gitattributes),
not by an invented replacement corpus.

```bash
python3 "$LAVA/target_configs/openssl/fuzzbench_inputs.py" \
  "$LAVA/target_bins/openssl-b0593c086dd303af31dc1e30233149978dd613c4" \
  --output "$LAVA/target_configs/openssl/fuzzbench-inputs"
```

## SQLite

### target_bins: source provenance and compilation

**Source:** Fossil `c78cbf2e86850cc6882d3f0bd5415f6e731c3c675ffe77bb343682c619cb8cd9`;
the script checks `manifest.uuid`. The harness is upstream `test/ossfuzz.c`,
linked with generated `sqlite3.o`. FuzzBench's `ossfuzz.dict` is optional mutation
data, not necessary for compilation or standalone replay.

**Reviewer check:** the [Dockerfile](https://github.com/google/fuzzbench/blob/3234e151d70f6093272a9b4155e68ee57faf986c/benchmarks/sqlite3_ossfuzz/Dockerfile)
contains the exact Fossil tarball URL; its YAML `commit` is empty, so there is
no subsequent revision override. [build.sh](https://github.com/google/fuzzbench/blob/3234e151d70f6093272a9b4155e68ee57faf986c/benchmarks/sqlite3_ossfuzz/build.sh)
compiles `test/ossfuzz.c` and lists the limit/debug defines below. The archive's
`manifest.uuid` records the full Fossil revision.

```bash
sudo apt-get install -y autoconf automake libtool tcl tcl-dev zlib1g-dev
cd "$LAVA/target_bins"
# Skip this download if the matching raw archive is already present.
curl -fL 'https://sqlite.org/src/tarball/sqlite.tar.gz?r=c78cbf2e86850cc6' \
  -o sqlite-fuzzbench-c78cbf2e86850cc6.tar.gz
tar xzf sqlite-fuzzbench-c78cbf2e86850cc6.tar.gz
cd sqlite
mkdir -p lava-driver
cp "$LAVA/target_configs/sqlite/fuzzbench_driver.c" lava-driver/fuzzbench.c
(
  mkdir bld
  cd bld
  export CFLAGS="$CFLAGS -DSQLITE_MAX_LENGTH=128000000 \
    -DSQLITE_MAX_SQL_LENGTH=128000000 -DSQLITE_MAX_MEMORY=25000000 \
    -DSQLITE_PRINTF_PRECISION_LIMIT=1048576 -DSQLITE_DEBUG=1 \
    -DSQLITE_MAX_PAGE_COUNT=16384"
  ../configure
  make -j"$JOBS"
  make sqlite3.c
  $CC $CFLAGS -I. -c ../test/ossfuzz.c -o ossfuzz.o
  $CC $CFLAGS -c ../lava-driver/fuzzbench.c -o ../lava-driver/fuzzbench.o
  $CXX $CXXFLAGS ossfuzz.o ../lava-driver/fuzzbench.o sqlite3.o \
    -o ossfuzz -pthread -ldl -lz
)
# ./bld/ossfuzz /absolute/path/to/input
```

LAVA's equivalent source checks/setup (see `ensure_archive` and
`setup_project` docstrings; no seeds or compilation):

```bash
python3 "$LAVA/target_configs/sqlite/fuzzbench_prepare.py" --tarfile "$LAVA/target_bins/sqlite-fuzzbench-c78cbf2e86850cc6.tar.gz"
python3 "$LAVA/target_configs/sqlite/fuzzbench_prepare.py" --setup-tree "$LAVA/target_bins/sqlite"
```

### target_configs: seed provenance and preparation

**Seeds:** all upstream `*.test` files verbatim, as in FuzzBench's Dockerfile.
Reference: 1,265 files, 1,263 retained after its size policy. These include Tcl
scripts; no SQL extraction is performed. The harness consumes SQL bytes (with
an optional selector/newline prefix) and uses an in-memory database. Database
files supplied to the SQLite CLI are a different interface. Preserve generated
`sqlite3.c`/`sqlite3.h` when eventually instrumenting: regeneration loses edits.

**Reviewer check:** the pinned
[Dockerfile](https://github.com/google/fuzzbench/blob/3234e151d70f6093272a9b4155e68ee57faf986c/benchmarks/sqlite3_ossfuzz/Dockerfile)
uses `find ... -name "*.test"` to create the corpus. Our
[fuzzbench_inputs.py](../target_configs/sqlite/fuzzbench_inputs.py) applies that same
file rule after checking the Fossil revision. It can run immediately after
extraction; building SQLite first is unnecessary for seeds.

```bash
python3 "$LAVA/target_configs/sqlite/fuzzbench_inputs.py" \
  "$LAVA/target_bins/sqlite" \
  --output "$LAVA/target_configs/sqlite/fuzzbench-inputs"
```

## libxml2

### target_bins: source provenance and compilation

**Source:** `c7260a47f19e01f4f663b6a56fbdc2dafd8a6e7e`. Use upstream `fuzz/xml.c`
plus `fuzz/fuzz.c`/`fuzz/fuzz.h`. FuzzBench's adjacent `target.cc` is unused by
its build recipe. This is `libxml2_xml`, not its separately pinned bug variant.

**Reviewer check:** [benchmark.yaml](https://github.com/google/fuzzbench/blob/3234e151d70f6093272a9b4155e68ee57faf986c/benchmarks/libxml2_xml/benchmark.yaml)
sets the revision, and [build.sh](https://github.com/google/fuzzbench/blob/3234e151d70f6093272a9b4155e68ee57faf986c/benchmarks/libxml2_xml/build.sh)
explicitly compiles/links `xml.o` and `fuzz.o` with the library. The raw download
is from GNOME's GitHub mirror at that same commit; the Dockerfile uses GNOME
GitLab. The extra file-reading adapter is copied from this repository after
extraction, not hidden inside the upstream archive.

```bash
sudo apt-get install -y autoconf automake libtool pkg-config zlib1g-dev liblzma-dev
# automake must be >= 1.16.3.
cd "$LAVA/target_bins"
curl -fL https://github.com/GNOME/libxml2/archive/c7260a47f19e01f4f663b6a56fbdc2dafd8a6e7e.tar.gz \
  -o libxml2-fuzzbench-c7260a4.tar.gz
tar xzf libxml2-fuzzbench-c7260a4.tar.gz
cd libxml2-c7260a47f19e01f4f663b6a56fbdc2dafd8a6e7e
./autogen.sh --disable-shared --without-debug --without-ftp --without-http \
  --without-legacy --without-python
make -j"$JOBS"
mkdir -p lava-driver
cp "$LAVA/target_configs/libxml2/fuzzbench_driver.c" lava-driver/fuzzbench.c
(
  cd fuzz
  make fuzz.o xml.o
  $CC $CFLAGS -c ../lava-driver/fuzzbench.c -o ../lava-driver/fuzzbench.o
  $CXX $CXXFLAGS xml.o fuzz.o ../lava-driver/fuzzbench.o -o xml \
    ../.libs/libxml2.a -Wl,-Bstatic -lz -llzma -Wl,-Bdynamic
)
# ./fuzz/xml /absolute/path/to/input
```

LAVA's equivalent source checks/setup (see `ensure_archive` and
`setup_project` docstrings; no seeds or compilation):

```bash
python3 "$LAVA/target_configs/libxml2/fuzzbench_prepare.py" --tarfile "$LAVA/target_bins/libxml2-fuzzbench-c7260a4.tar.gz"
python3 "$LAVA/target_configs/libxml2/fuzzbench_prepare.py" --setup-tree "$LAVA/target_bins/libxml2-c7260a47f19e01f4f663b6a56fbdc2dafd8a6e7e"
```

### target_configs: seed provenance and preparation

**Seeds:** the script runs upstream `make -C fuzz seed/xml.stamp`, which packages
tests using `fuzz/genSeed.c`. Configure/build the library first as above.
Reference: 308 bundles, 307 retained. Inputs encode parser options and
URL/content entity pairs; raw XML documents are not equivalent. Keep the
initializer/entity loader: this harness exercises several parser interfaces
and serialization. Static zlib/lzma archives are required by the link above.

**Reviewer check:** FuzzBench's pinned
[build.sh](https://github.com/google/fuzzbench/blob/3234e151d70f6093272a9b4155e68ee57faf986c/benchmarks/libxml2_xml/build.sh)
calls `make seed/xml.stamp`. The actual test globs and generator command are in
upstream [fuzz/Makefile.am](https://github.com/GNOME/libxml2/blob/c7260a47f19e01f4f663b6a56fbdc2dafd8a6e7e/fuzz/Makefile.am);
[fuzz/genSeed.c](https://github.com/GNOME/libxml2/blob/c7260a47f19e01f4f663b6a56fbdc2dafd8a6e7e/fuzz/genSeed.c)
implements the encoding. Our [fuzzbench_inputs.py](../target_configs/libxml2/fuzzbench_inputs.py)
runs that upstream rule rather than reimplementing its serialization.

```bash
# Requires the configured/built library from the compilation subsection.
python3 "$LAVA/target_configs/libxml2/fuzzbench_inputs.py" \
  "$LAVA/target_bins/libxml2-c7260a47f19e01f4f663b6a56fbdc2dafd8a6e7e" \
  --output "$LAVA/target_configs/libxml2/fuzzbench-inputs"
```

## libpng

### target_bins: source provenance and compilation

**Source:** `cd0ea2a7f53b603d3d9b5b891c779c430047b39a`. The upstream harness is
`contrib/oss-fuzz/libpng_read_fuzzer.cc`. The following feature edits and prefix
come from that pin's `contrib/oss-fuzz/build.sh`.

**Reviewer check:** [benchmark.yaml](https://github.com/google/fuzzbench/blob/3234e151d70f6093272a9b4155e68ee57faf986c/benchmarks/libpng_libpng_read_fuzzer/benchmark.yaml)
sets the revision; the pinned upstream
[build.sh](https://github.com/glennrp/libpng/blob/cd0ea2a7f53b603d3d9b5b891c779c430047b39a/contrib/oss-fuzz/build.sh)
contains the feature edits, prefix and harness link command below. This is a
raw libpng archive; zlib is a separately installed dependency, and the adapter
comes explicitly from `target_configs/`. See the provenance limits below.

```bash
sudo apt-get install -y autoconf automake libtool zlib1g-dev
cd "$LAVA/target_bins"
curl -fL https://github.com/glennrp/libpng/archive/cd0ea2a7f53b603d3d9b5b891c779c430047b39a.tar.gz \
  -o libpng-fuzzbench-cd0ea2a.tar.gz
tar xzf libpng-fuzzbench-cd0ea2a.tar.gz
cd libpng-cd0ea2a7f53b603d3d9b5b891c779c430047b39a
sed -e 's/option STDIO/option STDIO disabled/' \
    -e 's/option WARNING /option WARNING disabled/' \
    -e 's/option WRITE enables WRITE_INT_FUNCTIONS/option WRITE disabled/' \
    scripts/pnglibconf.dfa > scripts/pnglibconf.dfa.temp
mv scripts/pnglibconf.dfa.temp scripts/pnglibconf.dfa
autoreconf -fi
./configure --with-libpng-prefix=OSS_FUZZ_
make -j"$JOBS" libpng16.la
mkdir -p lava-driver
cp "$LAVA/target_configs/libpng/fuzzbench_driver.c" lava-driver/fuzzbench.c
$CC $CFLAGS -c lava-driver/fuzzbench.c -o lava-driver/fuzzbench.o
$CXX $CXXFLAGS -std=c++11 -I. contrib/oss-fuzz/libpng_read_fuzzer.cc \
  lava-driver/fuzzbench.o .libs/libpng16.a -lz -o libpng_read_fuzzer
# ./libpng_read_fuzzer /absolute/path/to/input
```

Two provenance limits in the original integration: the Dockerfile copies the
upstream build script before its pinned checkout, and clones zlib v1.2.13 but
the inspected pinned script simply links host `-lz`. This guide freezes the
pinned script's logic and uses installed zlib. An archived image/script is
needed to establish the exact historical script/dependency versions.

For LAVA query builds, `instrument_exclude_dirs` also excludes the libpng
configuration/prefix generators and `contrib/oss-fuzz/libpng_read_fuzzer.cc`.
The upstream C++ harness is still compiled and linked unchanged; queries and
eventual bug sites belong to the libpng C library and the small file driver.
LAVA currently emits invalid edits in implicit/constexpr C++ standard-library
code when this harness is preprocessed and instrumented. Excluding that file
avoids changing the harness or dropping the decoder from instrumentation.

LAVA's equivalent source checks/setup (see `ensure_archive` and
`setup_project` docstrings; no seeds or compilation):

```bash
python3 "$LAVA/target_configs/libpng/fuzzbench_prepare.py" --tarfile "$LAVA/target_bins/libpng-fuzzbench-cd0ea2a.tar.gz"
python3 "$LAVA/target_configs/libpng/fuzzbench_prepare.py" --setup-tree "$LAVA/target_bins/libpng-cd0ea2a7f53b603d3d9b5b891c779c430047b39a"
```

### target_configs: seed provenance and preparation

**Seeds:** all source-tree `*.png`, excluding paths containing `crashers`:
169 source files, 156 unique retained inputs. FuzzBench's extra
`seeds/seed.png` copied to `/opt/seeds` is not included by this packaging rule.
The harness's memory reader, transformations and checksum handling differ from
`pngtest`; keep its generated headers and `OSS_FUZZ_` symbol prefix.


**Reviewer check:** the pinned upstream
[build.sh](https://github.com/glennrp/libpng/blob/cd0ea2a7f53b603d3d9b5b891c779c430047b39a/contrib/oss-fuzz/build.sh)
uses `find ... -name "*.png" | grep -v crashers`. Our
[fuzzbench_inputs.py](../target_configs/libpng/fuzzbench_inputs.py) uses that same rule;
it does not substitute the Dockerfile's extra `/opt/seeds` file. It can run
on the unbuilt raw source tree.

```bash
python3 "$LAVA/target_configs/libpng/fuzzbench_inputs.py" \
  "$LAVA/target_bins/libpng-cd0ea2a7f53b603d3d9b5b891c779c430047b39a" \
  --output "$LAVA/target_configs/libpng/fuzzbench-inputs"
```
