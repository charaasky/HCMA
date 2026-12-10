# Upgrading the architecture directory

## BREAKING (core library API): authority is derived, not declared — `GovernedMemory`/`Operator` split

The importable `hcma` core no longer lets a single `GovernedMemory` object both write facts and
self-declare authority. That was the audit finding: `write(source="usuario", verified=True)` and
`promote_claim(author=...)` let the writer grant itself authority, contradicting the README promise
"authority is derived by the monitor, never declared by the writer". The facade is now two views of
the SAME store:

- `GovernedMemory(path, mode=...)` — the AGENT's view. `write()` always lands as a claim
  (`source='base'`, `verified=0`, `authority=0`). Passing `source`/`author`/`verified`/`meta`/
  `derived_from` raises `PermissionError`. It cannot write reserved namespaces (`u:`, `revocado:`,
  `chunk:`, …) and exposes NO governance methods (`promote_claim`/`delete`/`register_pubkey`/…).
- `Operator(path, name=...)` — the TRUSTED plane (the host/monitor). Writes canonical facts
  (`source`/`verified`) and promotes claims with its OWN `name` (it does not accept an arbitrary
  author). It has the governance methods the agent lacks.

Migration: replace `mem.write(k, v, source="usuario", verified=True)` with
`Operator(db, name="usuario").write(k, v, source="usuario", verified=True)`; replace agent writes
(`source="base"`) with `GovernedMemory(db).write(k, v)`. This is an API-level separation, NOT a
process boundary: in research mode everything runs in one process, so the real containment is still
`mode="full"` (single-writer monitor + Firecracker/vsock).

---

The source directory is now `architecture/`. The old directory name is not
retained as a link. Existing installations must update service units, local
configuration, and operational commands before restarting.
Within `architecture/`, the directories are now `review-notes`, `setup`, and
`gvisor/bundle-agent`. The previous names are not retained as links, so update
external references to those paths as part of the migration.
The installer and uninstaller are now `architecture/hcma-install.sh` and
`architecture/hcma-uninstall.sh`. Update scripts and operator runbooks that invoke
the previous filenames; they are not retained as wrappers.
The core setup and health-check scripts are now `architecture/setup/hcma-setup.sh`
and `architecture/setup/hcma-health-check.sh`. Update external commands and
automation that invoke their former filenames as well.
The VM harness entry points are `architecture/vm/hcma-vm-test.sh`,
`hcma-vm-provision.sh`, and `hcma-vm-teardown.sh`; update external invocations.
The gVisor test scripts use `hcma-test-*` names and the agent rootfs builder is
`build_rootfs_agent.sh`; update any external commands or guest image build
steps that invoke the former names.
The Firecracker launcher is now deployed as `/var/lib/hcma-firecracker/launch.py`.
Deploy the new launcher and update the installed Firecracker service unit before
restarting it; older units still refer to the former launcher path.
The dashboard semantic-index module is `skill_index.py` and the router
calibration script is `calibrate_router.py`. Update external imports and
automation that refer to their former names; no legacy module is provided.
Several agent, calculator, connector, signer, and audit modules now have English
filenames. Update external imports and commands, redeploy the monitor and signer
code, and rebuild the Firecracker and gVisor root filesystems before starting
the updated services. Stored source identifiers and protocol fields are unchanged.
The CVT, speaker, associative baseline, and skill builder Python modules also use
English filenames; update any external imports of their former names.
The domain pipeline, domainless flow, domain candidate generator, example
files, and declarative CVT and luminaire domain modules also have English
filenames. Update external imports and file references; serialized domain IDs
and response fields retain their existing values.
Experiment scripts now use `experiment_` names, and `extraccion.py` is now
`extraction.py`. Update external imports and commands; existing result-data
filenames and serialized fields have not been renamed.
The extractor scripts now use `extract_local.py`, `extract_omml.py`, and
`extract_pdf_formulas.py`; update external imports and invocations accordingly.
The security scan and deontic modules are now `security_scan.py` and
`deontics.py`; update external imports and redeploy the monitor modules.
The ablation module is now `ablation.py`; update external imports and redeploy
the monitor modules. Existing ablation configuration and stored values retain
their names.
The topology modules are now `topology.py`, `block_topology.py`, and
`topology_to_schematic.py`. Update external imports and redeploy consumers;
existing topology data fields retain their names.
The reconciliation and session modules are now `reconciliation.py` and
`sessions.py`. Update external imports, deploy the updated dashboard and monitor
code together, and redeploy the monitor library. Existing API paths and stored
fields retain their names.
The simulator and verification modules are now `simulator.py`,
`work_verification.py`, and `symbolic_verification.py`; update external imports
and rebuild or redeploy components that include them. Existing simulation IDs
and stored verification data retain their names.
The physical, shape, and Lean verifier modules are now `physical_verifier.py`,
`shape_verifier.py`, and `lean_verifier.py`; the gVisor monitoring module is
now `gvisor_monitoring.py`. Update external imports and commands, redeploy the
monitor library and consumers together, and rebuild affected guest images.
The requirements and troubleshooting guide is now
`architecture/TROUBLESHOOTING.md`; update external links to the former filename.
The dashboard's existing error API and ledger names remain unchanged.
The objective and request flow modules are now `objective.py` and
`ask_anything.py`. Update external imports and commands and redeploy the monitor
and consumers together. Existing objective fields and operation names remain
unchanged.
The SQLite memory, monitor facade, canonical intent, deliverable, and ingestion
modules now use English filenames, including `sqlite_memory.py`,
`monitor_facade.py`, `canonical_intent.py`, `deliverable.py`, and
`hcma_ingest.py`. Update external imports and commands, deploy the updated
monitor, proxy, dashboard, and their libraries together, and rebuild affected
guest images. Existing database contents, protocol fields, and output paths
retain their names.
The SQLite memory class is now `HCMAMemorySQLite`; update existing imports to
the new name.
Dashboard role values are now `admin`, `user`, and `viewer`. Existing database
rows and requests using `usuario` or `visor` remain accepted and are normalized
when read or updated. API responses expose the English values, so external API
clients that compare role strings should accept the new values before upgrading.
The skill router uses `select_skill` and `create_skill` and English keyword names.
Update external imports and calls; router decision values and stored fields are unchanged.
The skill index exposes `SkillIndex`, `build_index`, and English helper names.
Update imports and calls that use the former Spanish names or keywords. The memory
SOC exposes `scan` and `coverage`; update calls using the former names.
Existing SOC fields and classification values are unchanged.
Chunk retrieval functions now use `search_chunks`, `find_chunk_by_position`,
`find_chunk_by_reference`, `find_chunk_by_chapter_verse`, and
`chapter_verse_in_query`. Update external callers to use these names.
Several Python APIs now use English names, including `declare_need`,
`current_authorization`, `sign_action`, `generate_key_pair`, `record_usage`,
and `register_deliverable`. Update external callers when deploying the updated
monitor, dashboard, and signer together; old method names are not retained.
The deliverable types are now `Deliverable` and `InvalidDeliverable`, and the
rendering functions are named `generate_pdf`. Update external Python callers.
The reviewed Spanish filenames, including `prototype.py`, `provenance.py`,
`execution_ledger.py`, `hcma_services.py`, and `component_selector.py`, now use
English names. Update external imports and script invocations, and redeploy the
monitor, proxy, dashboard, and their dependencies together. Existing serialized
data, API fields, and operation names retain their names.
The functional mechanism module is now `functional_mechanism.py`. Update
external imports and redeploy its consumers; existing mechanism data and grades
retain their names.
The lineage, inventory, epoch, orchestrator, and observer modules now use English
filenames. Update external imports and commands, redeploy the monitor library,
and reinstall the audit and px watcher service units before restarting them.
Existing epoch state, ledger fields, and operation names remain unchanged.
The action-governance module is now `action_governance.py`, and the governance
incident registration script is `register_governance_incident.py`. Update
external imports and commands and redeploy the monitor library and its consumers
together. Existing authorization records and operation names remain unchanged.
The tool, incident, and task modules are now `tool_lifecycle.py`,
`incident_lifecycle.py`, and `task_pool.py`; the manifest modules are
`signed_manifest.py` and `system_manifest.py`. Update external imports and
commands, redeploy the monitor library and consumers together, and use the
updated setup script. Existing manifest formats and stored operation names remain
unchanged.
The health-check script now prints its human-readable status in English; its
exit status remains 0 for success and 1 for failures. Update any external
automation that parsed the former Spanish text to use the exit status instead.

## Existing installations: back up before updating

**Do not update the checkout before taking the backup.** Git can replace the
old directory and silently remove ignored files inside it, including the
dashboard database, certificates, or VM artifacts. This applies whether the
current source directory is `arquitectura/` or `architecture/`: Git can also
replace the three renamed nested directories. Save or commit any tracked changes
under the current source directory; do not rely on a normal Git stash to save
ignored files. Use a backup location outside the repository with enough free
space, accessible only to the operator, and retain a separate verified backup
of important data.

Stop all HCMA services that read or write the checkout, including the dashboard,
before backing up, and leave them stopped until after restoring and checking the
files. Stopping writers is necessary for a consistent SQLite backup. Follow the
site's service shutdown procedure and preserve the service enablement state.

After fetching the target revision, obtain the helper from that revision without
checking it out, and run it from the root of the **current** checkout. Replace
`<target-ref>` with the fetched revision to install and choose a new backup path:

```sh
git show <target-ref>:upgrade_architecture.py > /tmp/hcma-upgrade-architecture.py
python3 /tmp/hcma-upgrade-architecture.py backup /secure/path/hcma-architecture-backup
python3 /tmp/hcma-upgrade-architecture.py prepare /secure/path/hcma-architecture-backup
```

The helper refuses an existing backup directory, a location inside the
repository, or tracked modifications under the old directory. It copies the
entire old directory and records its tracked paths; the backup may be large and
may contain secrets. `prepare` checks that local files still match the backup,
then moves untracked and ignored files into its `staged/` directory. This also
prevents untracked files from blocking the checkout. If either step fails, do
not update the checkout: retain the backup and inspect both the old directory
and `staged/` before recovering any files. Do not restart services yet.

Update the checkout using the project's normal procedure, then, still with the
services stopped, run:

```sh
python3 /tmp/hcma-upgrade-architecture.py restore /secure/path/hcma-architecture-backup
```

Restore copies the previously untracked or ignored files into `architecture/`
from the backup without overwriting existing paths. It stops if it finds a conflict or a symlink
in a destination parent; resolve conflicts manually using the retained backup.
Files previously under the three renamed directories are restored under their
English paths, including generated gVisor agent root filesystems. The helper
rejects mappings that would cause multiple files to overwrite one another.
The helper removes only empty directories left at the old location; if files
remain there, it reports them for manual inspection and does not delete them.
Inspect ownership, permissions, database contents, configuration, and artifacts
before restarting the services that were running. The helper copies file metadata
where possible but does not replace a system-level backup or verify a database.
Before restarting, inspect installed HCMA systemd units and their drop-ins with
`systemctl cat <unit>` and update any old repository paths to the corresponding
`architecture/` paths. Apply the same change to external configuration,
automation, aliases, and deployment scripts that refer to the old location.
Use the site's normal unit deployment process, preserving custom settings and
service enablement; run `systemctl daemon-reload` after updating unit files.
Do not restart a unit until its effective configuration and restored data have
been checked. Keep the backup until the installation has passed its health
checks. The helper restores files only; it does not modify installed services or
external configuration.
