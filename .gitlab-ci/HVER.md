# HVer in GitLab CI

The `hver-version` job allocates a numeric core for each new `develop` pipeline and stores it in an immutable Git tag `hver/attempt/<pipeline-id>/<YEAR.DOY.SEQ>`. The job is serialized with `resource_group`; retrying it in the same pipeline reuses the reservation. The core is passed in a dotenv artifact. A `testing` pipeline finds an ancestor reservation with the same source tree and uses its core. After required testing jobs succeed, `hver-qa-gate` creates `hver/qa/<pipeline-id>/<core>`. A `main` pipeline must find an ancestor QA marker with the same source tree. Promotion retains the core, even across dates. Builds for other branches use commit-based image tags, not HVer releases.

When recovering allocation state, the allocator considers the package manifest and existing numeric Git release tags, including legacy padded tags. If published artifacts exist without corresponding Git tags, operators must reconcile the highest published version before restarting allocation.

The allocator needs `GITLAB_PERSONAL_ACCESS_TOKEN`, `GITLAB_TOKEN` or `GITLAB_ACCESS_TOKEN` with project API permission to create repository tags, including on the relevant branches. Configure token access and tag protection for the `hver/*` namespace, and do not delete or retarget these tags. The runner must have access to the repository history and the GitLab API. `VERSION_TIMEZONE` is the organization's IANA time zone; change it consistently with other private repositories. The currently configured `America/Argentina/Cordoba` represents UTC−03:00.

For the first rollout, run a new `develop` pipeline and promote its exact source tree through `testing` before running a normal `main` release: older commits have no HVer reservation or QA marker. A main pipeline without a matching QA marker stops rather than inventing a new version. Merge commits are accepted when their source tree matches the gated commit. Configure the resource group process mode to `oldest_first` if queued pipeline order must follow pipeline creation order. Configure GitLab to avoid out-of-band writes to the `hver/*` tags and use registry immutability if available. The serialized build job and manifest checks prevent routine retry overwrites within this pipeline; registry-side policy is needed to protect against external writers and registry races.

For recovery, set `VERSION_OVERRIDE=1` and the applicable `E1_VERSION`, `E2_VERSION` or `E3_VERSION` to a valid historical HVer version. This bypasses normal allocation and promotion checks and is only for deliberate restoration. Image publication refuses to overwrite a different existing tag; a missing historical artifact requires a reproducible rebuild and digest verification. The override does not recreate missing reservation history.

Lint, type checking, Semgrep, Snyk and Trivy are temporarily advisory in the existing pipeline: they can fail without blocking QA. The QA marker therefore confirms that blocking jobs passed, not that every advisory check succeeded. Restore mandatory policies separately when the temporary exception ends. GitLab's stage and job configuration, protected branches, and merge permissions remain part of the enforcement boundary.

Run the local tests with `node --test .gitlab-ci/tests/hver.test.mjs`. Test against a non-production GitLab project and registry before enabling this pipeline: tag API access, protected-tag policy, runner availability, and registry manifest behavior depend on the deployed GitLab instance.

## Scope and direct releases

Reservations are per GitLab project. Related repositories requiring a shared HVer sequence need a coordinated cross-project allocator; this pipeline does not provide one.
