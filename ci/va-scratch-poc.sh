#!/bin/sh
set -eu

IMAGE="${IMAGE:-lamassu-va-scratch-poc:local}"
PLATFORM="${PLATFORM:-linux/amd64}"
VERSION="${VERSION:-scratch-poc}"
SHA1VER="${SHA1VER:-$(git rev-parse HEAD)}"

set -- \
  --load \
  --platform "$PLATFORM" \
  --build-arg "SHA1VER=$SHA1VER" \
  --build-arg "VERSION=$VERSION" \
  -f ci/va-scratch-poc.dockerfile \
  -t "$IMAGE"

if [ -d vendor ]; then
  set -- --build-context vendor=./vendor "$@"
fi

docker buildx build "$@" .

user="$(docker image inspect --format '{{.Config.User}}' "$IMAGE")"
architecture="$(docker image inspect --format '{{.Architecture}}' "$IMAGE")"

[ "$user" = "65532:65532" ] || {
  echo "unexpected image user: $user" >&2
  exit 1
}

case "$architecture" in
  amd64|arm64) ;;
  *)
    echo "unexpected image architecture: $architecture" >&2
    exit 1
    ;;
esac

echo "scratch image: $IMAGE"
echo "platform: $PLATFORM"
echo "architecture: $architecture"
echo "user: $user"
echo
echo "Run the runtime smoke test with a rendered VA config:"
echo "  VA_CONFIG_FILE=/path/to/config.yml DOCKER_NETWORK=lamassu-poc \\"
echo "  VA_ENV_FILE=/path/to/va-poc.env IMAGE=$IMAGE ./ci/va-scratch-runtime-smoke.sh"
