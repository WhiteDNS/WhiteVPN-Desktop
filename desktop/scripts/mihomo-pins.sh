# WhiteVPN Android 1.8.0-beta.2 core inputs. Source this from setup and build.
FLCLASH_REPO="https://github.com/WhiteDNS/FlClash.git"
FLCLASH_COMMIT="6631f476312c6b5da0418178f3d4c3f47ba2d52b"
MIHOMO_REPO="https://github.com/WhiteDNS/mihomo.git"
MIHOMO_COMMIT="deef0cffd2fdc136c30e5ed887b4f77fae6fa6c9"
MIHOMO_UPSTREAM_COMMIT="af0c8cd6fe314e01cad8bb6bfbe3df717262a1a0"
MIHOMO_MERGED_TREE="bb40a02d416275b36b63225ada054d0de3eb38f7"
MIHOMO_TAG="v1.19.35"
export GOTOOLCHAIN=go1.26.8
MIHOMO_AWG_PATCH="${ROOT_DIR}/native/engines/mihomo-amneziawg-v3.patch"
MIHOMO_BUILD_ID="${FLCLASH_COMMIT}-${MIHOMO_MERGED_TREE}-${GOTOOLCHAIN}-$(git hash-object "${MIHOMO_AWG_PATCH}" "${ROOT_DIR}/scripts/prepare-mihomo-amneziawg.sh" | tr '\n' ':')"
