#!/bin/bash
# Plays the VIGEX demo against a fresh throwaway Blue and screenshots it. FAST=1: only check, no video; add PICTURES=1 to renew report/img/ too.
# The video has NO burnt-in captions: record the audio over it, using demo/captions.srt as the timed script.
# Needs Docker (image blue-soc-411-blue), Node 22+, FFmpeg, Chromium, and Ollama on 127.0.0.1:11434 with llama3.2.
set -e
cd "$(dirname "$0")/.."
IMAGE=${BLUE_IMAGE:-blue-soc-411-blue}
PORT=${DEMO_PORT:-8412}
NAME=blue-demo
new() { python3 -c "import secrets; print(secrets.token_urlsafe(32))"; }
pw=$(python3 -c "import secrets; print(secrets.token_urlsafe(9))")
ingest=$(new)
out=$(mktemp -d); mkdir "$out/frames"
# The password record (salt.hash) is computed inside the image, where blue.signin and its dependencies live.
record=$(docker run --rm "$IMAGE" python -c "from blue import signin; print(signin.protect('$pw'))")
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" --network host \
  -e BLUE_INGEST_TOKEN="$ingest" \
  -e "BLUE_LOGIN_1=Dana Reed:$record" \
  -e AI_PROVIDER=ollama -e OLLAMA_URL=http://127.0.0.1:11434 -e OLLAMA_MODEL=llama3.2 \
  "$IMAGE" uvicorn blue.api:app --host 127.0.0.1 --port "$PORT" >/dev/null
trap 'docker rm -f "$NAME" >/dev/null 2>&1; rm -rf "$out"' EXIT
echo "Waiting for Blue to come up and train the detector…"
seed() { docker exec -e BLUE_INGEST_TOKEN="$ingest" "$NAME" python -m lab.load_demo "http://127.0.0.1:$PORT" 2>/dev/null; }
ok=""; for _ in $(seq 120); do if seed; then ok=1; break; fi; sleep 2; done
[ -n "$ok" ] || { echo "Blue never became ready"; docker logs "$NAME" | tail -20; exit 1; }
for src in ad linux cisco fortinet; do docker exec -e BLUE_INGEST_TOKEN="$ingest" "$NAME" python -m lab.attack "$src" "http://127.0.0.1:$PORT" >/dev/null; done
shots=report/img; [ "$FAST" = 1 ] && [ -z "$PICTURES" ] && { mkdir "$out/shots"; shots=$out/shots; }
node demo/story.mjs "http://127.0.0.1:$PORT" "$out" "$shots" dana.reed "$pw"
[ "$FAST" = 1 ] && exit 0
cp "$out/captions.srt" demo/captions.srt
ffmpeg -v error -y -f concat -i "$out/frames/list.txt" -vf "fps=15,scale=1280:720:force_original_aspect_ratio=decrease,pad=1280:720:0:0:color=0x0b2a4a" -t "$(cat "$out/seconds")" -c:v libx264 -crf 25 -preset veryfast -pix_fmt yuv420p -movflags +faststart demo/demo.mp4
ffprobe -v error -show_entries format=duration,size -of default=nw=1 demo/demo.mp4
echo "Done. Video: demo/demo.mp4 · script with timings: demo/captions.srt · screenshots in $shots"
