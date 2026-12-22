#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
SENSOR_IMAGE='ciscotalos/snort3@sha256:f15f714fd61ade114b1039687dd43352cae26cd6401b89f2b03404e0d21e322f'
OUT="${SENTINEL_SENSOR_OUTPUT:-output/sensor-smoke}"
mkdir -p "$OUT"
python3 lab/generate_pcap.py --output "$OUT" > "$OUT/generator.log"
COMMON=(--rm --network none --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" --entrypoint /home/snorty/snort3/bin/snort -e SNORT_LUA_PATH=/home/snorty/snort3/etc/snort -v "$PWD:/work:ro" -w /work)
docker run "${COMMON[@]}" "$SENSOR_IMAGE" -V > "$OUT/snort-version.txt" 2>&1
docker run "${COMMON[@]}" "$SENSOR_IMAGE" -c /work/sensor/snort.lua -R /work/sensor/local.rules -T > "$OUT/config-check.log" 2>&1
rm -f -- "$OUT/alert_json.txt"
docker run "${COMMON[@]}" -v "$PWD/$OUT:/results" "$SENSOR_IMAGE" -c /work/sensor/snort.lua -R /work/sensor/local.rules -r /results/lab-fixtures.pcap -A alert_json -l /results > "$OUT/snort-run.log" 2>&1
python3 scripts/verify_sensor.py "$OUT"
