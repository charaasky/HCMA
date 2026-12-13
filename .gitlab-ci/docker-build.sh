#!/bin/sh
set -eu

branch="${CI_COMMIT_BRANCH:-}"
default_branch="${CI_DEFAULT_BRANCH:-}"
commit_sha="${CI_COMMIT_SHORT_SHA:-}"
registry_image="${CI_REGISTRY_IMAGE:-}"

if [ -z "$branch" ] || [ -z "$commit_sha" ] || [ -z "$registry_image" ]; then
  echo "ERROR: Missing required CI variables." >&2
  exit 1
fi

case "$branch" in
  "$default_branch")
    releaseversion=$(sh .gitlab-ci/resolve-version.sh e3)
    ;;
  develop)
    releaseversion=$(sh .gitlab-ci/resolve-version.sh e1)
    ;;
  testing)
    releaseversion=$(sh .gitlab-ci/resolve-version.sh e2)
    ;;
  *)
    releaseversion="feature-${commit_sha}"
    ;;
esac

if [ -z "$releaseversion" ]; then
  echo "ERROR: Unable to determine release version." >&2
  exit 1
fi

echo "Release version: '${releaseversion}'"

# A retry must not overwrite an already published tag with a different build.
version_image="${registry_image}:${releaseversion}"
commit_image="${registry_image}:${releaseversion}-${commit_sha}"
version_manifest="$(docker manifest inspect "$version_image" 2>/dev/null || true)"
commit_manifest="$(docker manifest inspect "$commit_image" 2>/dev/null || true)"
if [ -n "$version_manifest" ]; then
  if [ -n "$commit_manifest" ] && [ "$version_manifest" = "$commit_manifest" ]; then
    echo "The same image is already published; retaining its version."
    exit 0
  fi
  echo "ERROR: Version tag already exists with different or unverifiable content." >&2
  exit 1
fi
if [ -n "$commit_manifest" ]; then
  # The prior attempt published its immutable commit tag but failed before promotion.
  docker pull "$commit_image"
  docker tag "$commit_image" "$version_image"
  docker push "$version_image"
  exit 0
fi

docker build --pull --build-arg "rversion=${releaseversion}" -t "${registry_image}:${commit_sha}" .
docker tag "${registry_image}:${commit_sha}" "${registry_image}:${releaseversion}"
docker tag "${registry_image}:${commit_sha}" "${registry_image}:${releaseversion}-${commit_sha}"

docker push "${registry_image}:${releaseversion}-${commit_sha}"
docker push "${registry_image}:${releaseversion}"

docker rmi "${registry_image}:${commit_sha}" || true
docker rmi "${registry_image}:${releaseversion}" || true
docker image prune -a --force || true
docker system prune -a -f || true
