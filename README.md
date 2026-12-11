# HPC software inventory

**A targeted, read-only application inventory across HPC login systems.**
The collector runs on Python 3.6 or newer and uses Bash for module commands.
Fleet collection uses the gateway's OpenSSH client to stream the collector to each remote host.

To deploy licensed software and publish release modules, see the [home-directory pilot](#pilot-both-installers-in-your-home-directory), [Install MATLAB on Linux](#install-matlab-on-linux) and [Install Tecplot 360 on Linux](#install-tecplot-360-on-linux).

## Quick start: pull and run on an HPC system

On each system, use your normal approved network access and log in
through your usual SSH/PuTTY session. The public repo can be cloned over HTTPS without GitHub credentials; use only your site's approved connectivity and transfer processes. The routine collector uses the Python standard library. Optional package CVE matching needs a site-provided Grype executable and database on each collecting host.

**If you already have the checkout on its main branch:**

```bash
cd /path/to/hpc-software-inventory
git pull --ff-only
```

**If you do not have the checkout yet:**

```bash
git clone https://github.com/ray12514/hpc-software-inventory.git
cd hpc-software-inventory
```

With your existing `systems.json`, run the whole fleet from the gateway:

```bash
python3 inventory.py fleet --systems systems.json --out reports/fleet
```

Open **Security actions** in `reports/fleet/report.md` for the manager report. Each Tecplot FFmpeg release finding shows the observed executable, its version, the upstream CVEs and the releases containing their fixes alongside the recommended action. The same table identifies branch matches and installs with insufficient version evidence. **Module detail** also lists observed versions by system and module. The same run writes plain text, HTML, CSV and JSON to that directory. To select just Radar, add `--system radar` if `radar` is its configured ID. Section 2 explains how to configure a new fleet.

For a standalone local inspection, confirm that Python 3.6 or newer is available and that your usual site
module environment is initialized. Replace `cluster-a` with the system ID
you are testing (for example, `cluster-b`, `cluster-c`, `cluster-d`, or `cluster-e`).

```bash
python3 --version
python3 inventory.py local --system cluster-a --resolve --out reports/cluster-a
cat reports/cluster-a/report.txt
```

If you want to inspect only one application, add `--app matlab` or
`--app tecplot`. For show-only collection with `local`, omit
`--resolve`. Preserve the generated snapshot if you plan to compare it
against another system or a later installation.

For MATLAB, read **SECURITY ACTIONS** at the top of the terminal report.
Each finding names the module, advisory and next action. The module detail
also shows the cumulative update for its own release and the latest release family.

The local `--system` is only the report label for the current system, not a remote connection or hostname lookup. Use `--site` for an optional center label.

To sweep multiple systems from one authorized login host instead, copy
`systems.example.json` to `systems.json`, fill in your SSH aliases, and
follow section 2 below. The controller does not need to be deployed
separately on each reachable remote system.

## 1. First run on one system

In your usual site login session (PuTTY is fine), establish the normal
application module environment the same way users do. Run from the checkout:

```bash
cd hpc-software-inventory
python3 inventory.py local --system my-system --out reports/my-system
```

This uses `module -t avail` and `module show` for the configured applications.
Local collection uses the module environment inherited from your session. Its
Bash children use the active module setup, including the Bash initialization
file under `MODULESHOME` when needed. For a site-specific setup, pass
`--module-init /path/to/site/modules-init.sh`.

For a stronger mapping from modules to their executables and installation
roots, optionally load **only** the selected application modules in independent
child shells:

```bash
python3 inventory.py local --system my-system --resolve --out reports/my-system-resolved
```

Use `--resolve` with normal, trusted site modulefiles. Modulefiles can run
site-defined hooks; although no MATLAB or Tecplot binary is launched and
the parent environment is unchanged, module loading is not a sandbox.
If a module requires another compiler or master module, establish that context
yourself first. On Lmod and versions of Tcl Environment Modules that support
`spider`, `--spider` can also find modules behind prerequisites. The report
marks these records `spider_only`. [Environment Modules hierarchy search](https://modules.readthedocs.io/en/latest/user-guide.html#spider)

## 2. Collect remotely from a central login/gateway

When your normal SSH authentication permits host-to-host access, log in to
the authorized gateway with PuTTY or your usual client. Run the controller on
that gateway, not from PuTTY on Windows itself.

```bash
cd hpc-software-inventory
cp -n systems.example.json systems.json
```

Start with one entry in your private `systems.json`. Replace `your-cluster-a-alias` with the destination you normally give SSH **on the gateway**. The key `cluster-a` is the ID you pass to `--system`.

```json
{
  "systems": {
    "cluster-a": {"host": "your-cluster-a-alias"}
  }
}
```

Add other entries as needed. The example uses the gateway's usual SSH username. To set a shared login, add `username` under `defaults`. A per-system username overrides that default, and a user written directly in `host` as `user@hostname` takes precedence. The optional `site` field is a report label. [Example configuration](systems.example.json)

```bash
# Show where this ID will run before opening an SSH session.
python3 inventory.py check-config --systems systems.json --system cluster-a

# Collect from that destination.
python3 inventory.py fleet --systems systems.json --system cluster-a \
    --out reports/cluster-a-first

# Once all aliases work, collect from the explicit list sequentially.
python3 inventory.py fleet --systems systems.json \
    --out "reports/fleet-$(date +%Y%m%d-%H%M%S)"
```

`fleet` and `collect` accept the same options. By default they read `systems.json` beside the script. Supply `--systems /path/to/systems.json` to choose another file. Repeat `--system` to select several IDs, or omit it to visit all configured systems in order.

The routine fleet command loads visible application modules in isolated shells, checks MATLAB release metadata and the Simulink component, and looks for bundled FFmpeg files in selected Tecplot installation directories. It reads the bundled Linux FFmpeg helper's version, compares it with the dated upstream release data, and records file checksums. These checks run independently of Grype. Use `--bundled-libs` for a full native-file inventory of both applications, or `--component-cves` for that inventory plus offline Grype matching. Either can be limited to one system with `--system`. Use `--discovery-only` for module discovery without loading modules or searching installed libraries. The standalone `local` command retains its opt-in checks.

From a terminal on the gateway, run the ordinary `fleet` command. It starts the gateway's `ssh` executable as your account and uses your OpenSSH settings for the destination. OpenSSH can show its usual host-key, password, or MFA prompt. If it asks about a new server, verify the fingerprint through the site's trusted channel before accepting. For GitLab CI or cron, fleet automatically selects batch mode when standard input is not a terminal. Use `--batch` to request that mode explicitly. It requires a previously trusted host key and disables SSH prompts.

For SSH targets, fleet starts a noninteractive Bash login shell by default. It reads the target's Bash login profiles once before selecting Python. Module discovery, `module show` and module loads inherit the resulting environment. This supports site-configured module systems, including Tcl Environment Modules on Cray. Cray sites can choose their own default module sets and search directories. [HPE system module environment setup](https://cpe.ext.hpe.com/docs/24.11/craype/setup_mod_env.html)

If a site requires the previous plain remote command, set `"login_shell": false` in that system's entry in `systems.json`. For a single run, `--no-login-shell` forces the plain command and `--login-shell` forces Bash login startup for the selected SSH targets.

Both `check-config` and `fleet` show the chosen route on your terminal. For SSH entries, they show the configured destination and the hostname, user and port obtained from the gateway's OpenSSH configuration when available. The actual connection tests DNS, host keys and authentication. Each host reports completion before the fleet advances.

Keep your existing `defaults.username` and host entries. For SSH targets, omit `python` to let the collector check the remote command's `PATH`. For example, if `python3` is 3.6 and `python3.11` is available, it chooses 3.11. A host with only Python 3.6 can also run the collector. The fleet run prints the selected interpreter and version. To pin one, set `"python": "/opt/python/bin/python3.11"` in that host's entry. Even `"python": "python3"` is an explicit choice. Local collection uses the interpreter you used to start `inventory.py`.

The default `"transport": "auto"` collects locally when the destination identifies this machine and account on a direct, standard-port connection. A cluster-wide alias can point at a login pool. When running on a member of that pool, you can explicitly set its entry to `{"transport": "local"}` in this gateway's configuration. A local entry always inventories the machine running the command. To exercise SSH even on the same machine, set `"transport": "ssh"` alongside `host`.

### If the report shows zero visible modules

Open the saved report on the gateway. This reads the snapshot offline.

```bash
python3 inventory.py terminal reports/cluster-a-first
```

Check the collection status, the detected module system and its `MODULEPATH` directories. A successful listing of nine modules with zero matches means none of the nine names matched the selected application. Its installation and security status remain unknown. Older snapshots can lack the listing count or module environment details.

1. Log in to the **target** as the same user. Compare its module system, search directories and visible applications with the report. In Bash, run:

   ```bash
   module -V
   printf '%s\n' "$MODULEPATH" | tr ':' '\n'
   module -t avail 2>&1 | grep -Ei 'matlab|tecplot'
   ```

2. If the manual login shows additional application directories, check where that site sets them. A profile can reserve setup for interactive shells or put it in a different login shell's startup file. In the affected entry of `systems.json`, set `module_init` to the trusted **remote Bash script** that selects the site's module system and establishes its application paths. Fleet sources this file before each module operation. Rerun the same fleet command.
3. If the paths agree, check the actual product names. The inventory recognizes names such as `math/matlab/R2025b`. For a different spelling, add the site's product name to `module_names` in a private catalog and pass `--catalog`. If the site exposes applications only through a programming environment, use its documented setup. On a system with hierarchy search, add `--spider` to find hierarchy-only records. The standard fleet run checks the executable and installation root of each visible module.

### If collection waits at “Collecting”

1. **Check which machine is being inspected.** Run `check-config` above from the same checkout and gateway. If the file or ID cannot be found, correct the file path or use a key listed under `systems`. To inspect your current login session directly, run `python3 inventory.py local --system cluster-a --out reports/local-check`. Here `cluster-a` labels the report.
2. **Compare a manual login with the fleet connection.** Fleet uses your local terminal for SSH prompts and opens a remote command session to run the inventory. Normal attended runs suppress routine OpenSSH greetings and show host-key, password and MFA prompts, collection stages and failures. To inspect a connection, select one system and add `--ssh-debug`.

   ```bash
   python3 inventory.py fleet --systems systems.json --system cluster-b \
     --ssh-debug --out reports/cluster-b-ssh-test
   ```

   Read the SSH exit code and client diagnostic lines on the terminal. The tool filters verbose SSH output and keeps it out of the inventory reports. `Permission denied` indicates an authentication failure. If you see `Authenticated to` followed by an error requesting a remote command, SSH accepted the login and the failure occurred later. If the site requires a remote terminal for command execution, use local collection in section 3.
3. **Use the last stage to narrow the wait.** A timeout before the remote Python start message can include SSH connection, authentication, shell startup or interpreter startup. If the login profile leaves Python outside `PATH`, set the host's `python` field to its absolute path. A timeout after the Python start message means collection began. If module discovery reports an unavailable module command, set `"module_init": "/path/to/site/modules-init.sh"` to the remote Bash initialization file. For a slow run, check the last stage on one system. By default SSH allows at least 300 seconds between recognized new collection stages or modules. Repeated output does not extend the deadline. The automatic limit for the whole host is two hours, or longer if a configured stage needs more time. An explicit `--host-timeout` sets a hard deadline for the whole session. Individual module operations default to 30 seconds (`--module-timeout`).

For troubleshooting, share the last stage and completion status. Redact actual usernames, hostnames and private paths from any output you share.

### If manual SSH works and fleet reports a host-key failure

Host keys identify the server. OpenSSH checks them before it authenticates your account or starts remote Python. During a terminal run (or with `--interactive`), the gateway's SSH configuration determines how to verify the host key. A shell alias or function named `ssh` can select a different executable or configuration file than the executable on the gateway's `PATH`. [OpenSSH host-key checking](https://man.openbsd.org/ssh_config#StrictHostKeyChecking)

1. From **the same gateway shell and account** where manual SSH works, run `type -a ssh` and `python3 inventory.py check-config --interactive --systems systems.json --system cluster-b`. Compare the executable, destination spelling, host-key lookup name, known-hosts files and proxy settings. Enter your usual OpenSSH **host alias** in `systems.json` if your working command uses one. An alias and a full hostname can select different configuration even when they reach the same address. With a jump host, check the name in the terminal warning. The jump host can report the key failure while the destination reports only a closed connection.
2. Run the printed **SSH test** from that shell. It uses the selected mode and runs the remote command `true`. An exit code of zero means the client connected, authenticated and executed a command. If the test works, rerun the single-host inventory with `--ssh-debug` and compare the last stage.
3. Interpret the reported reason before changing a trust record.

   | Result | Next step |
   | --- | --- |
   | Unknown key | Check the lookup name and trust source. Obtain the expected host fingerprint or host CA from the remote site's published information or administrator. Use the site's normal enrollment procedure on the gateway, then retry. A fingerprint printed during a failed connection is the identity the peer presented. |
   | Changed key | Keep the connection blocked. Give the site administrator the affected lookup name and the file and line OpenSSH reported, if available. Verify any rotation, host replacement or login pool change through that independent channel before updating a saved entry. |
   | Revoked key | Leave the revocation in place and contact the administrator responsible for that server or jump host. |
   | Generic verification failure | Retry one ID with `--interactive --ssh-debug`; check the reported lookup name, files and any jump-host warning against the working manual login. |

You can search a particular known-hosts file locally with `ssh-keygen -F 'lookup-name' -f /path/to/known_hosts`. Use the exact lookup name that OpenSSH uses, including brackets and port when shown. This read-only search also works for hashed host entries. Keep its output on the gateway. [OpenSSH host lookup](https://man.openbsd.org/ssh-keygen#F)

## 3. If SSH between systems is restricted

Run the `local` command independently inside each permitted site session.
Bring back each `snapshot.json` through an approved file-transfer method and
merge them on your controller (unique system IDs):

```bash
python3 inventory.py report --out reports/combined \
    reports/cluster-a/snapshot.json reports/cluster-b/snapshot.json
```

The report operation is offline; it does not contact a cluster. Local and
SSH collection have the same schema.

## 4. Read the results — terminal first

The `local`, `fleet`/`collect`, and `report` commands now print a formatted
terminal report automatically. No browser, web server, pager, pip package, or
GUI is required. Output is grouped by system, then application, then module.
For each module you see the observed release, maintenance update, exact build
(if recorded), default and alias indicators, the module tree and modulefile,
installation root, executable and product metadata. Direct symbolic links and
paths that resolve differently through a linked ancestor are distinguished;
their canonical targets are shown beneath the original paths.

The output adapts to terminal width, and color is used only on an interactive
terminal by default (respecting `NO_COLOR` and `TERM=dumb`). All the status
labels remain legible without color. Long paths wrap instead of silently
truncating; exact unwrapped paths are preserved in the structured exports.

View an existing inventory without loading modules or making SSH connections:

```bash
python3 inventory.py terminal reports/cluster-a
python3 inventory.py terminal reports/fleet --app matlab
python3 inventory.py terminal reports/fleet --width 120 --color never
```

You can also use `cat reports/cluster-a/report.txt` or your usual terminal pager
to read the saved plain-text report. Pass `--no-terminal` to the collection
commands if you only want files. `--width` and `--color auto|always|never`
apply to terminal display; the saved `report.txt` is always plain text.

Each output directory contains:

| File | Purpose |
| --- | --- |
| `report.txt` | Primary terminal-first report; plain text, including symbolic-link targets and application/module paths |
| `report.html` | Standalone, browser-friendly report with summary cards, cross-system review, release/update comparisons and expandable paths; no external assets |
| `report.md` | Security actions with supporting FFmpeg versions and CVEs, maintenance and release comparisons, and evidence by system and module |
| `bundled-libraries.csv` | Observed library paths and FFmpeg checksums, with `scan_scope` identifying a focused or full scan. Full scans also include ELF consumers |
| `inventory.csv` | One row per advertised module; paths, alias targets, product version/update metadata and status, filterable in a spreadsheet |
| `assessment.json` | Computed system review and rows with release, update, build, and security findings including source, action and confirmed root when available |
| `snapshot.json` | Raw structured evidence, comparator catalog, full path/symlink and file fingerprint records |

The catalog includes release families, dated maintenance targets and reviewed advisories.
The release-family targets are:

| Product | Latest release | Vendor announcement |
| --- | --- | --- |
| MATLAB | R2026b | [September 24, 2026](https://www.mathworks.com/company/newsroom/mathworks-introduces-release-2026b-of-matlab-and-simulink.html) |
| Tecplot 360 | 2026 R1 | [November 12, 2026](https://tecplot.com/products/tecplot-360/new-in-tecplot-360/) |

This does not certify the latest patch/update level. Check the vendor's
maintenance release information and your site's approved version policy before
deciding to replace software. MATLAB's root-level
[`VersionInfo.xml`](https://www.mathworks.com/matlabcentral/answers/438125-how-can-i-determine-if-matlab-or-matlab-runtime-are-installed)
provides the release, build version and update description without starting
MATLAB or checking out a license. Multiple distinct metadata files are retained, and conflicting release or update/build evidence is flagged. The collector follows the modulefile and installation symlink to the canonical path, then checks only candidate install roots for this metadata. Tecplot release-family labels and paths
are only hints until the maintenance build is confirmed through authoritative
product metadata or an approved separate verification. Explicit update / maintenance release suffixes in module names or canonical paths are retained as hints, not independently verified build numbers. A bare release name is not proof of update 0.

Evidence is separated into module labels, advertised aliases and modulepath
entries, the active modulefile location from `module show`, canonical
paths, symlink targets, declared install roots, executable candidates, and
optionally independently loaded PATH/root observations. The tool preserves
same-name entries in multiple modulepath directories as listed files; it
queries the active winner, not every shadowed modulefile's contents.
A default is resolved via the module system's unversioned name rather
than assuming the newest spelling is the default.

Status interpretation:

- `matches_release`, `older_release`, `newer_than_baseline`: the observed
  release-family comparison. See `release_evidence` for confidence:
  `product_metadata`, `install_path_hint`, or `module_label`.
- `version_evidence_conflict`: a label, path, or metadata disagrees; investigate.
- `unknown`, `inspection_incomplete`, `not_visible`: no reliable comparison.
  Missing from the current environment is not the same as uninstalled.
- `module_unavailable`, `ssh_timeout`, `ssh_or_remote_command_failed`, etc.:
  collection failed; not evidence that applications are absent.
- A failed optional load is separate from static show evidence.
  Executables already on PATH are marked as preexisting, not attributed
  to the loaded application.

### MATLAB security actions

The bundled catalog includes **CVE-2026-105043**, which applies to **Simulink before R2026b**.
The inventory reads the release from `VersionInfo.xml` and checks for the standard Simulink
block library in that same installation. A confirmed finding names the canonical install
directory and recommends upgrading Simulink to R2026b or later. A module named `25.1`
(R2025a) or `25.2` (R2025b) can identify a release family. The label alone cannot
establish which products are installed there. [CVE record](https://nvd.nist.gov/vuln/detail/cve-2026-105043) · [MathWorks version mapping](https://www.mathworks.com/support/requirements/previous-releases.html)

For a linked installation, read **Security actions** in `report.md`. Each finding can show the module's install path, the links encountered along that path, their immediate targets, and the final installation directory. For example, `/apps/matlab/current` might point to `supported`, which in turn points to `/shared/mathworks/R2024a`. Relative targets are interpreted from the directory containing each link. Two modules on the same system can lead to one physical installation.

The Simulink evidence identifies the standard library the collector checked (`toolbox/simulink/blocks/library/simulink.slx`) and the result. A dangling link, a loop, an unreadable library, or a target outside the release directory requires verification. The collector inspects paths described by the module environment and the expected library location. The finding identifies an installed version covered by the advisory. Determining whether a user opened a malicious model requires separate evidence.

Run a fresh `fleet` collection to capture the link chain on each system. Regenerating a report from an older snapshot can show any paths or leaf link targets it recorded. Intermediate links that the old collector skipped require a fresh collection.

| Report status | How to use it |
| --- | --- |
| `affected` | The captured installation evidence meets a reviewed rule. Follow its action and source for the listed root. Aliases can point to the same installation |
| `review_required` | Check the missing or conflicting evidence named in the action. Older snapshots lack component evidence. Recollect with the updated inventory to check the installed library |
| `no_match` | The evidence falls outside the configured rules. Coverage is limited to those rules |
| `no_rules` | The selected catalog has no advisories for this application |

The check covers module-visible installations and inspects one known Simulink library
layout. An absent or unreadable marker leaves component presence unknown. A full
vulnerability scanner can also examine bundled third-party libraries and installations
outside the module tree.

For a fleet offering Simulink with MATLAB R2024a, R2025b or R2026a, all three Simulink releases are within the published range. For workflows that use Simulink, offer matching MATLAB and Simulink products at R2026b or later in a separate installation. An older installation that still offers affected Simulink remains in scope even if a module defaults to R2026b. The CVE names Simulink. Retiring an entire older MATLAB installation is a separate site decision. [CVE-2026-105043](https://nvd.nist.gov/vuln/detail/CVE-2026-105043) · [MathWorks release matching](https://www.mathworks.com/matlabcentral/answers/99276-can-i-install-the-toolboxes-of-one-release-of-matlab-with-another-release) · [Install a new MATLAB release](https://www.mathworks.com/help/install/ug/get-new-matlab-release.html)

If users need an older MATLAB release without Simulink, install that release into a fresh directory and select MATLAB and the toolboxes their workflows need. Leave out Simulink and review the installer's product dependency messages. Check the installed product selection and test those workflows before switching the module. Confirm that the affected Simulink installation is no longer accessible before closing its finding. A missing marker in the new inventory leaves component presence unverified. Record the verified product selection alongside that result. [MathWorks installation guide, Select Products](https://www.mathworks.com/help/pdf_doc/install/install_guide.pdf#page=24)

To report a site retirement decision, copy `catalog.json` to a private location and
append a rule under `applications.matlab.advisories`. Specify an `id`, a `source`
(the advisory or ticket), an `action`, and the exact affected `release`. Narrow the
rule with an exact four-part `build`, an exclusive `before_update` number, or both.
Optional `platform` values are `linux`, `darwin` and `win32`. The supported component
selector is `"component": "simulink"`. A documented cross-release boundary can use
`before_release` in place of `release`. Use a removal action only for the scope
specified by the site or vendor. A missing prerequisite produces a verification
message. The tool only reports actions. Pass the private file with `--catalog`
when collecting or running `report` on saved snapshots. MathWorks Bug Reports
can be filtered by product, release and the **Security Issue** type. [MathWorks Bug Reports FAQ](https://www.mathworks.com/support/bug_reports/faq.html)

### Bundled FFmpeg checks

To regenerate the Markdown from a fleet run that already recorded FFmpeg observations, run the following command on the reporting system. It reads the saved snapshot locally and writes `reports/fleet-review/report.md`.

```sh
python3 inventory.py report --out reports/fleet-review reports/fleet/snapshot.json
```

On Linux, the usual fleet command runs the bundled FFmpeg executable with `-version` when it finds an eligible native helper in a verified Tecplot installation. The report shows the executable path, its reported version, and a comparison with the reviewed upstream release on the same branch. The command uses the observed binary and the module's recorded library search directories. The probe has a short timeout, takes no media input and does not launch Tecplot. Where the installation provides only shared libraries or the helper cannot run, the report shows the version as unknown. An embedded version string is labeled as a hint.

The release check works offline with the dated `ffmpeg_releases` data in `catalog.json`. The supplied catalog covers upstream branches from 4.3 onward and records whether each appears on the downloads page or only in the release archive. A later release that lists security fixes prompts review of the cited CVEs and vendor backports. A match to a branch's latest reviewed release describes patch currency. Confirming that a build is acceptable still requires considering its enabled features, vendor fixes and site requirements. Locally packaged versions retain their full suffix. The report compares recognizable distro revisions using the reported upstream base. Development snapshots and ambiguous custom builds require their distributor's records. [FFmpeg security fixes](https://ffmpeg.org/security.html) · [FFmpeg releases](https://ffmpeg.org/download.html)

The focused search checks known FFmpeg filenames first and inspects up to 32 additional candidate files per Tecplot root. Its default time budget is 15 seconds per root. See `searched_directories` and `issues` in `snapshot.json` for the paths visited and limits reached. For a replacement copied into the install directory, `bundled-libraries.csv` has each observed file's path, resolved target, and SHA-256. The helper's reported version applies to that executable. A separately replaced `.so` needs its own build evidence, such as a reviewed checksum. Use `--bundled-libs` for an expected copy under an unusual directory.

With `--bundled-libs`, `bundled-libraries.csv` lists native library files and ELF consumers by system, module and physical installation for both MATLAB and Tecplot. With `--component-cves`, read `package_evidence_status` to see whether the package scanner tied each file to a versioned package, and `versioned_packages` for the identified names and versions. A package identified elsewhere in the same installation leaves an unmapped `.so` unassessed. An optional `version_hint` identifies an FFmpeg helper whose binary contains a recognizable release banner. Check `snapshot.json` for skipped paths and scan limits. If the report shows a scan deadline was reached, adjust `--bundle-timeout` for those installations.

The full native scan also examines loader dependencies. On Linux, `NEEDED` names the shared libraries requested by an ELF file. `RPATH` and `RUNPATH` describe embedded search paths. A successful load check records the exported `LD_LIBRARY_PATH` directories in order, including paths the module added. An external directory from this list is a possible lookup location. For a direct dependency in a normal glibc process, an applicable old-style `RPATH` can take precedence over `LD_LIBRARY_PATH`, while `RUNPATH` follows it. A launcher's changes, runtime plugin selection and the loader cache can affect the actual file used. The dependency report uses static evidence. [Linux dynamic loader search rules](https://man7.org/linux/man-pages/man8/ld.so.8.html)

Tecplot 360 2026 R1 replaced bundled FFmpeg 4.3.1 with 8.1.1 to address security vulnerabilities. The release notes refer readers to FFmpeg for the CVE details. For example, CVE-2020-35964 names upstream 4.3.1, and FFmpeg lists its fix under 4.3.2. FFmpeg also lists CVE-2026-8461 and CVE-2026-30999 under 8.1.2, a later release on the replacement's branch. Check the installed build and any backported fixes before recording a CVE as confirmed. The optional `ffmpeg_vendor_update` catalog entry supplies the vendor context for the report. [Tecplot 360 2026 R1 release notes](https://tecplot.azureedge.net/products/360/2026r1/360-release-notes.html) · [NVD entry for CVE-2020-35964](https://nvd.nist.gov/vuln/detail/CVE-2020-35964) · [FFmpeg security fixes](https://ffmpeg.org/security.html)

Site checksum rules are optional. For a reviewed site finding, set `ffmpeg_policy` under the relevant application in a **private copy** of `catalog.json`. Set `source` to your advisory or approval ticket, `affected_sha256` to an array of exact affected file digests, and `approved_sha256` to an array of exact approved file digests. Use the SHA-256 of the installed component bytes. Pass the private catalog with `--catalog`. An empty policy is informational. Each approval covers the matching file and reviewed finding.

Maintainers can refresh the FFmpeg release data on a connected workstation with `python3 scripts/refresh_ffmpeg_releases.py`. Review and distribute the resulting catalog. For a saved set of official pages, use `--html-dir DIR --reviewed YYYY-MM-DD` with `security.html`, `download.html`, and `archive.html` (the upstream release archive index). Routine fleet runs use the shipped catalog. A saved snapshot with a measured version can be reassessed against a newer catalog using the existing `report` command. [FFmpeg release archive](https://ffmpeg.org/releases/)

### Other packaged-component CVEs

Add `--component-cves` when you need a read-only package advisory check of both products, including the full native file inventory. On each collecting host, provide the site's Grype executable on `PATH` and a current, pre-provisioned Grype database. For a nondefault database location, export `GRYPE_DB_CACHE_DIR` in the remote login environment. The scanner runs locally against each observed installation root, with database updates, application update checks and external lookups disabled. A gateway-only database cannot serve the other hosts automatically. [Grype directory scan](https://oss.anchore.com/docs/reference/grype/cli/) · [Database configuration](https://oss.anchore.com/docs/reference/grype/configuration/)

```bash
# Optional package scan for one fleet target
python3 inventory.py fleet --systems systems.json --system radar --component-cves --out reports/radar-packages

# Equivalent standalone local collection
python3 inventory.py local --system radar --resolve --component-cves --out reports/radar
```

Open **Security actions** in `report.md` for totals and **Packaged-component advisory candidates** for the module, root, identified package count, scanner version and database build date. Candidate details give the package version, advisory ID, severity, fixes and package evidence locations when supplied. A candidate needs review against the vendor build, backports and affected functionality. Zero identified packages, zero matches among identified packages, scanner failures and incomplete scans have separate results. Embedded code and proprietary components without identifiable metadata can remain uncovered. The terminal and plain-text reports show the host, installation root, coverage gaps and up to five advisory candidates per root. The Markdown shows up to 20 matches per root and `snapshot.json` retains up to 250, with omission counts. Each temporary output file is limited to 32 MiB. A failed or oversized scan leaves coverage open. For a release decision, reconcile unidentified files and incomplete scans with the vendor's component inventory, published advisories and your site's ACAS findings.

### Release vs. maintenance updates

The release-family comparison uses the latest vendor release. The separate
maintenance comparison uses the reviewed target for the **observed release
family** (e.g., R2025b Update 2 is compared against the R2025b update target,
not an R2026b update number). The same principle applies to Tecplot 360
Maintenance Release numbers.

- `matches_reviewed_update`, `older_reviewed_update`, or
  `newer_than_reviewed_update`: comparison of explicit update numbers,
  qualified by `update_evidence`.
- `target_not_verified`: no authoritative update target recorded in the catalog.
- `installed_update_unknown`: known target, but no explicit installed update number.
- `release_not_resolved`, `update_evidence_conflict`: review the evidence before comparing.
- A reviewed exact build (if available, `latest_build`) is compared separately
  against installed product metadata. Different builds are not automatically
  ordered or considered unsuitable.

**Maintaining the offline catalog.** Review [MathWorks Downloads](https://www.mathworks.com/downloads/)
and [MathWorks update guidance](https://www.mathworks.com/help/install/ug/update-mathworks-software-with-internet.html),
and [Tecplot release history](https://tecplot.com/products/tecplot-360/tecplot-360-ex-features-time/)
or [Tecplot Downloads](https://tecplot.com/downloads/) on a connected workstation.
The public Tecplot history lists 2025 R2 Maintenance Release 2 (April 20, 2026)
and 2024 R1 Maintenance Release 1 (December 2, 2024). These are recorded
with sources and review dates. The December 7, 2026 MATLAB review covers R2019a
through R2026b. For example, R2025a has a reviewed target of Update 1 and
R2025b has Update 7. To refresh these numbers, check the numbered Linux installer
linked for each family on the MathWorks Runtime page. MathWorks documents that
these installers correspond to the latest MATLAB software update for that release.
Install licensed MATLAB updates using MathWorks Downloads. [Update mapping](https://www.mathworks.com/support/faq/matlab-runtime-update-faq.html) · [Download table](https://www.mathworks.com/products/compiler/matlab-runtime.html)

For each confirmed release, edit its entry under the application's
`maintenance` object, setting `latest_update` to the verified integer
(or null if unknown), optional `latest_build` to the exact vendor build string,
`reviewed` to the verification date, and `source` to the authoritative URL.
Use a separate catalog for locally approved targets if needed. A future
catalog update can be applied to already-collected inventory without any
new SSH or application inspections:

```bash
python3 inventory.py report --catalog catalog.json \
    --out reports/reassessed reports/fleet/snapshot.json
```

Catalog updates are prepared on a connected workstation. The inventory uses that reviewed data offline on the fleet.

Exit status: 0 = all host-level discoveries completed (individual module
rows may still need review), 1 = invalid input or report error, 2 = at least
one host-level discovery failed (partial results are still written).

## 5. Detect changes with the same module name

Collect before and after in separate directories, in the same environment
and with the same collection options. Then:

```bash
python3 inventory.py diff reports/before/snapshot.json reports/after/snapshot.json \
    --out reports/observed-changes.json
```

Example: `MATLAB/R2025b` might still be advertised even though its modulefile,
installation symlink, or build metadata changed. Compare the fingerprint
fields to detect those changes. The diff distinguishes newly listed modules,
no-longer-listed modules, changed evidence, incomplete inspections, and
unchanged observed evidence.

The snapshot diff uses hashes for modulefiles and other regular files up to 2 MiB and records size, mtime and path for larger executables. For an in-place FFmpeg replacement, the diff lists the old and new SHA-256 when both scans observed the same path under the same installation root. `bundled_hash_comparison` shows how many paths had hashes in both scans. Comparing a focused scan with a full scan gives partial coverage even if their observed hashes match. Missing hashes leave the file's change status unknown. The overall comparison covers the recorded paths, symlinks and metadata. An unreachable system produces a collection failure.

## 6. Add another application

Maintain `catalog.json` (or use a separate file via `--catalog`).
The same collector works with any configured application. Add a record in
`applications`, for example:

```json
"example-app": {
  "display": "Example App",
  "module_names": ["example-app", "exampleapp"],
  "executables": ["example"],
  "root_variables": ["EXAMPLE_ROOT", "EXAMPLE_HOME"],
  "version_scheme": "numeric",
  "latest_release": "3.2.1",
  "source": "https://example.org/releases"
}
```

The collector matches exact product-name components case-insensitively,
including categorized names such as `math/MATLAB/R2025b`. Add a site's alternate
product name to `module_names` when needed. Supported comparisons are MATLAB release families,
Tecplot year/release-number families, and plain dotted numeric releases.
Unrecognized naming schemes and labels are reported as unknown rather than
incorrectly sorted. Select only one application if desired:
`--app matlab` or `--app tecplot` (repeat for multiple apps).

Update the catalog on a connected workstation after reviewing vendor release
notes. Remote hosts never need vendor-site connectivity. If a site-approved
target differs from vendor latest, keep a separate catalog with the approved
target and document its provenance, rather than silently altering vendor data.

## Pilot both installers in your home directory

Use a fresh home-directory prefix for each application. Unpack your media archives into a separate directory. For MATLAB, point `--media` at the extracted directory containing `install`, `installer_input.txt` and the product archives. For Tecplot, point `--installer` at the Linux `.sh` inside the archive. Use the release names and license files that match your staged media.

```bash
pilot="$HOME/hpc-install-pilot"

python3 scripts/install_matlab.py --release R2026b --stage-only \
  --media "$pilot/media/matlab" --prefix "$pilot/apps/matlab/R2026b" \
  --modulefile "$pilot/build-modules/matlab/R2026b" --module-root "$pilot/modulefiles" \
  --fik-file "$pilot/license/R2026b.fik" --license-file "$pilot/license/license.dat" \
  --accept-license

python3 scripts/install_tecplot.py --release 2026R1 --stage-only \
  --installer "$pilot/media/tecplot/tecplot360_2026r1_linux64.sh" \
  --prefix "$pilot/apps/tecplot/2026R1" \
  --modulefile "$pilot/build-modules/tecplot/2026R1" --module-root "$pilot/modulefiles" \
  --accept-license
```

Stage mode checks that the vendor installer completed and that the expected launcher exists. For MATLAB it also checks the installed Simulink library against the requested profile. The scripts print the `module use` and `module load` commands for a private module tree under each prefix. From a fresh shell, use those commands and check the selected executable with `command -v matlab` or `command -v tec360`. You can also inspect MATLAB's `VersionInfo.xml` or try `tec360 -v` to see the installed version. [MathWorks installation metadata](https://www.mathworks.com/matlabcentral/answers/438125-how-can-i-determine-if-matlab-or-matlab-runtime-are-installed) · [Tecplot command line](https://tecplot.azureedge.net/products/360/current/360-quick-reference.html)

When the license server is available, rerun with the same install inputs and remove `--stage-only`. The installer reuses the files, runs the licensed test and publishes to the chosen home-directory module root. Add `--slurm-smoke` to test on a compute node that can see your home directory. After the pilot passes, run the installer again with a fresh prefix and the site module paths and verify the production install there.

## Install MATLAB on Linux

Run `scripts/install_matlab.py` on a host that can write to the installation prefix and module directories. Stage the complete Linux installation media for the release, including `install`, `installer_input.txt` and the product archives. Pass `--accept-license` once you have accepted the MathWorks terms. [MathWorks silent installation](https://www.mathworks.com/help/install/ug/install-noninteractively-silent-installation.html)

- `--fik-file` takes a private plain-text file containing only the File Installation Key for the release and network entitlement. Get the key from MathWorks License Center under **Install and Activate** or from your license administrator. For some older releases the administrator retrieves it under **Advanced Options**. Save the key as one line, for example in `R2024a.fik`, with file permissions `0600`. [Get the File Installation Key](https://www.mathworks.com/help/install/ug/get-license-file-and-file-installation-key.html) · [Keys for previous releases](https://www.mathworks.com/matlabcentral/answers/102845-where-can-i-find-my-license-file-and-file-installation-key)
- `--license-file` takes the configured network license file, commonly `license.dat`, from your license administrator. The running MATLAB process checks out a license from the network server. The host that runs the smoke test needs to be able to reach it. For an online GUI installation, sign in with your MathWorks account and select the linked network license, then provide the network license file when prompted. [MathWorks network client installation](https://www.mathworks.com/help/install/ug/install-products-on-client-machines.html)

**Example 1. Install R2024a without Simulink and apply an offline update.** These are example site paths. Replace Update 6 with the update your site has approved. Point `--update-package` at the unpacked Linux update package and `--expect-update` at its numeric update level.

```bash
python3 scripts/install_matlab.py --release R2024a --without-simulink \
  --media /shared/media/MATLAB/R2024a-linux \
  --prefix /shared/apps/matlab/R2024a-u6 \
  --modulefile /shared/deploy/modulefiles/matlab/R2024a-u6 \
  --module-root /shared/modulefiles \
  --fik-file /private/licenses/R2024a.fik --license-file /private/licenses/license.dat \
  --update-package /shared/media/MATLAB/R2024a-update6-linux --expect-update 6 \
  --accept-license
```

**Example 2. Install R2026b with Simulink from staged media using the default.**

```bash
python3 scripts/install_matlab.py --release R2026b \
  --media /shared/media/MATLAB/R2026b-linux \
  --prefix /shared/apps/matlab/R2026b-with-simulink \
  --modulefile /shared/deploy/modulefiles/matlab/R2026b-with-simulink \
  --module-root /shared/modulefiles \
  --fik-file /private/licenses/R2026b.fik --license-file /private/licenses/license.dat \
  --accept-license
```

The default product selection is MATLAB and Simulink. Existing commands can also pass `--with-simulink` explicitly. Pass `--without-simulink` for the older releases you're rebuilding as MATLAB-only. Add a licensed toolbox by repeating `--product` with names from the media template, for example `--product Signal_Processing_Toolbox`. When omitting Simulink, select toolboxes that can operate without it.

The script runs the installed MATLAB in batch mode to verify its location, release, requested update level and Simulink selection. It also checks the Simulink library on disk. In the first example, `/shared/modulefiles/matlab/R2024a` links to `/shared/deploy/modulefiles/matlab/R2024a-u6`. Users load `matlab/R2024a`. For a later cumulative update, give the candidate a **new prefix and physical modulefile**, and reuse the same `--release` and `--module-root`. The public link switches only after verification. [MathWorks cumulative updates](https://www.mathworks.com/help/install/ug/update-mathworks-software-with-internet.html)

A rerun with the same installation inputs reuses the completed build and repeats verification. For example, restore license-server access after a failed batch check and rerun the command. If the vendor installer or updater stopped partway through, inspect the reported error and retry with a fresh prefix. An existing regular file at the public release name needs a deliberate site migration before the script can publish there.

Test from a regular user's compute allocation. The installer uses a `022` umask and writes a `0644` modulefile. The install account needs write access. Users need traversal through the parent directories, read access to the modulefile and installed files, and permission to execute MATLAB.

```bash
module use /shared/modulefiles
module load matlab/R2024a
command -v matlab
matlab -batch "disp(matlabroot); disp(matlabRelease); assert(isempty(ver('simulink')))"
```

## Install Tecplot 360 on Linux

Stage the Linux `.sh` from My Tecplot. The vendor's silent installer takes a fresh, space-free install parent and creates the product directory beneath it. On a network license, the RLM server holds the license key. Supply `--license-server port@hostname` to set `teclmd_LICENSE` in the module, or leave that option off to use the existing site or job environment. [Tecplot silent installation](https://kb.tecplot.com/2011/11/01/is-there-a-way-to-do-a-silent-install-of-tecplot-products/) · [Tecplot network licensing](https://kb.tecplot.com/2022/10/11/auto-connect-to-licenseserver/)

```bash
python3 scripts/install_tecplot.py --release 2026R1 \
  --installer /shared/media/Tecplot/tecplot360_2026r1_linux64.sh \
  --prefix /shared/apps/tecplot/2026R1-build117211 \
  --modulefile /shared/deploy/modulefiles/tecplot/2026R1-build117211 \
  --module-root /shared/modulefiles \
  --license-server 27100@license.example.org \
  --slurm-smoke /path/to/site-smoke.sbatch --accept-license
```

The smoke test checks `tec360 -v` against the requested release and saves a layout using licensed batch mode. Use the existing [FFmpeg checks](#bundled-ffmpeg-checks) to review the exact bundled version and any site replacement. A movie-export check in your site job can also exercise the encoder Tecplot actually uses. [Tecplot batch processing](https://tecplot.azureedge.net/products/360/current/help/users_manual/batch.html)

### Stable module names and updates

| Option | Purpose |
| --- | --- |
| `--prefix` | Physical installation for this build |
| `--modulefile` | The Tcl file for this build, outside all public module trees |
| `--module-root` | The shared directory already on users' `MODULEPATH`. The installer creates or switches `matlab/R2024a` or `tecplot/2026R1` beneath it |

For a maintenance update, change the physical prefix and modulefile to identify the new build. Keep the same release and module root. Once verification passes, the installer atomically switches the public release symlink. The previous modulefile and install stay on disk. Older names already published independently, such as `matlab/R2024a-update5`, still need to be moved out of the active tree once dependent jobs or Open OnDemand configurations use the stable name. Check `module -t avail matlab tecplot` from a fresh user session.

A `.generic` file is a common site convention for sharing Tcl logic across releases. Some sites point each version symlink at that code and have it look up the requested version. These installers generate a self-contained Tcl file per build. Use `readlink` and `module show` to check where an existing release points before migrating it. MATLAB-only builds print a notice on module load. For older releases it directs Simulink users to an approved R2026b or later module. To add the notice to a build created by the earlier installer, rerun with the same install inputs and a new `--modulefile` path. [Environment Modules shared modulefiles](https://modules.readthedocs.io/en/latest/cookbook/tips-for-code-reuse.html) · [Simulink advisory](https://nvd.nist.gov/vuln/detail/cve-2026-105043)

### Slurm smoke tests and GitLab

Add `--slurm-smoke /path/to/site-smoke.sbatch` to either installer to run the runtime checks on a compute node. Copy [the sample Slurm job](scripts/smoke_app.sbatch) or add the line below to your existing Bash job after its usual module initialization and license setup. Start with the application module unloaded. Keep your existing Slurm account and partition directives.

```bash
set -euo pipefail
source "${HPC_SMOKE_CHECK:?Run through the installer with --slurm-smoke}"
# Any additional site checks go here. Let a failed check fail the job.
```

The test loads the final release name from a temporary module tree and checks that it resolves to the candidate executable. MATLAB runs its batch verification and, for a Simulink build, checks out a Simulink seat. Tecplot performs its licensed layout test. The installer waits for a successful job and a smoke-test result before switching the public link. The submission and compute nodes need the same view of the install and module storage. Omit `--slurm-smoke` to run the runtime check on the installer host. [Slurm sbatch](https://slurm.schedmd.com/sbatch.html)

In GitLab, use a manual deployment job on a site runner with the shared mounts and permission to submit to Slurm. Serialize deployments targeting the same module tree with a GitLab `resource_group`. Pass protected file variables to MATLAB's `--fik-file` and `--license-file` options. Run once per shared installation. Point Open OnDemand at the public module name used by the job. [GitLab resource groups](https://docs.gitlab.com/ci/resource_groups/)

## Delivery and maintenance

Use the standalone
`hpc-software-inventory` checkout on a connected site and update it with
`git pull --ff-only`. The inventory itself has no build or Python package installation step. Alternatively transfer
`inventory.py`, `catalog.json`, `systems.example.json`, and this README
through an approved process to an offline system; no build is needed.

Keep real host mappings and reports out of Git. `systems.json` and
`reports/` are ignored; prefer that report directory. Results can reveal
internal topology and install paths—review them and follow your site's
data handling policy before sharing. The collector deliberately does not
persist full modulefile output, license-server settings, or environment dumps.

## Validation

```bash
python3 -m unittest discover -s tests -v
```

Inventory tests use controlled Lmod/Tcl-like output, temporary modulefiles,
symlinks, MATLAB metadata, a local fake SSH transport and timeout/unreachable evidence.
Installer tests run simulated vendor commands and load the published modulefile with Tcl when available.
Real vendor installations, Slurm and license servers, remote
authentication, and site module conventions still need a first controlled
run on the target systems.

Implementation references: [Lmod terse output](https://lmod.readthedocs.io/en/stable/105_terse_output.html),
[Environment Modules command reference](https://modules.readthedocs.io/en/stable/module.html),
[OpenSSH configuration](https://man.openbsd.org/ssh_config),
[MathWorks installation version metadata](https://www.mathworks.com/matlabcentral/answers/438125-how-can-i-determine-if-matlab-or-matlab-runtime-are-installed).
