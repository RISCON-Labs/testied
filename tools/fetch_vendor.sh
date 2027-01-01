#!/bin/sh
# Re-creates public/vendor from the official npm releases, byte for byte, and checks each
# tarball against the integrity value the npm registry publishes. Nothing is minified or
# rewritten here: the 3D room page maps the bare "three" imports with an import map.
set -eu
SITE="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

fetch() { # name version expected-integrity
  npm pack "$1@$2" --json >pack.json 2>/dev/null
  got="$(python3 -I -c 'import json,sys; print(json.load(open("pack.json"))[0]["integrity"])')"
  [ "$got" = "$3" ] || { echo "integrity mismatch for $1@$2: $got" >&2; exit 1; }
}
fetch three 0.187.0 'sha512-Qiu7R+Cmh8CstZsY1uJOSWnVlfo7ZtNLV7mF8Jltk3LB3AtDu9cRZlcnRKkAk8Y4z6KKw35z7Y7Urd7jWY8etA=='
fetch @sparkjsdev/radix 0.0.2 'sha512-R/VcNPOIom5fdkxPK6Pc9ae9mq6Ay7Eehty5Ysmf6jsjRNat3iQyUpLTwnfyPxWv8gQ3piR/rLNudmFt7KGDsg=='
fetch @sparkjsdev/spark 2.5.0 'sha512-7tQXSaJhwxNA1iblSUIrCaKzKfiUxLrp+nWigcIw92ftqr6JM85xzQxBhoLywQGI//PbboRIhxWC7smjLEvaOw=='
mkdir three radix spark
tar -xzf three-0.187.0.tgz -C three
tar -xzf sparkjsdev-radix-0.0.2.tgz -C radix
tar -xzf sparkjsdev-spark-2.5.0.tgz -C spark

V="$SITE/public/vendor"
rm -rf "$V/three-0.187.0" "$V/radix-0.0.2" "$V/spark-2.4.0" "$V/spark-2.5.0"
mkdir -p "$V/three-0.187.0/build" "$V/three-0.187.0/examples/jsm/postprocessing" "$V/radix-0.0.2/dist" "$V/spark-2.5.0/dist"
cp three/package/build/three.module.js three/package/build/three.core.js three/package/build/three.tsl.js three/package/build/three.webgpu.js "$V/three-0.187.0/build/"
cp three/package/examples/jsm/postprocessing/Pass.js "$V/three-0.187.0/examples/jsm/postprocessing/"
cp three/package/LICENSE "$V/three-0.187.0/LICENSE"
cp radix/package/dist/radix.module.js "$V/radix-0.0.2/dist/"
cp radix/package/LICENSE "$V/radix-0.0.2/LICENSE"
cp spark/package/dist/spark.module.min.js "$V/spark-2.5.0/dist/"
cp spark/package/LICENSE "$V/spark-2.5.0/LICENSE"
echo "vendor files written; run: node tools/check_site.mjs (and refresh public/vendor/manifest.json if versions change)"
