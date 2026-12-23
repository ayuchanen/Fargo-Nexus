# AyuNexus - The World Nexus Engine

AyuNexus is an offline-first memory vault designed for local archival.
It does not make network connections, upload data to cloud services, or
require third-party packages.

## Vault

Initialize a local vault:

```sh
python3 ayunexus.py init ./vault
```

Record a file and its metadata:

```sh
python3 ayunexus.py add ./vault ./document.txt \
  --note "Miyo desk archive" \
  --week 2026-W52 \
  --source local
```

List numbered memories and verify stored objects:

```sh
python3 ayunexus.py list ./vault
python3 ayunexus.py verify ./vault
```

Vault contents are kept under `vault/objects` and `vault/manifest.jsonl`.
The manifest records only its own metadata and file-derived information:
sequence number, timestamp, source, week, note, original name, size, SHA-256,
and stored object ID.

## Fairlight and device logging

Use source names that describe the origin without collecting credentials or
network identity. Examples:

```sh
python3 ayunexus.py add ./vault ./fairlight-session.wav \
  --source "Fairlight CMI" --week 2026-W52
python3 ayunexus.py add ./vault ./ipad-note.txt \
  --source "iPad" --week 2026-W52
python3 ayunexus.py add ./vault ./bluetooth-note.txt \
  --source "Bluetooth" --week 2026-W52
```

## Offline operation

The CLI uses the Python standard library only. It has no HTTP client,
cloud SDK, voice daemon, or network listener. Run it in a network-isolated
environment if isolation is part of the archive policy.

## Personal protection companion

The first local companion checks text for urgency, possible fraud,
private-information requests, and personal-distress signals:

```sh
python3 ayunexus.py protect "至急、パスワードと口座番号を送ってください"
echo "これはテストです" | python3 ayunexus.py protect
```

This MVP is a deterministic, on-device heuristic. It does not infer intent,
make a diagnosis, replace emergency support, or upload text anywhere.
