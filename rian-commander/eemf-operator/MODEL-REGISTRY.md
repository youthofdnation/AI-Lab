# Commander Model Registry

Project applications use the Commander metadata endpoint `POST /v2/registry/mcp`. The staging service exposes it when transfer mode, direct mode, and `RIAN_STAGE_MODEL_REGISTRY_JSON` are configured. Model deployment, promotion and inference continue to use their existing approvals.

## Client contract

Pass a project-specific bearer over HTTPS. The operator config binds its SHA-256 to the tenant, existing approving owner, client reference and project. The service resolves those identities itself. The project bearer can use the following five MCP tools.

| Tool suffix after `rian_v2_registry_` | Arguments in addition to project | Result |
| --- | --- | --- |
| devices | none | Enrolled devices and volume IDs, GPU, per-device VRAM, mounted capacity and free space, worker installation and readiness, observation time and freshness |
| models | optional model_id, version, after | Immutable releases, size, identity, provenance, license, ownership, rights evidence, central root, run requirements, verification and execution observations per device, latest request and state |
| sync | model_id, version, source, target, request_key | Idempotent direct project request, inspection status, owner permission center |
| status | request_id | Current state, bytes, rate, ETA, approved scope and expiration. An archived receipt contains its ID and terminal state |
| cancel | request_id | Cancellation of an outstanding request in the requesting project |

The client library `model-registry-client.mjs` implements those calls. It never reads model files. Supply a URL and credential from the project's deployment configuration.

```js
const client = new CommanderModelClient({endpoint, token, project});
const {models} = await client.models({model_id: 'vision', version: 'v2'});
const {request_id} = await client.sync({
  model_id: 'vision', version: 'v2', source: centralDevice, target: computeDevice,
  request_key: crypto.randomUUID()
});
const progress = await client.status(request_id);
```

Select both ID and version to obtain per-file hashes. A one-file model reports that file's SHA-256. For a multi-file release, `sha256` and `manifest_sha256` identify the ordered JSON manifest of relative paths, sizes and SHA-256 values. A historical holder receipt and its timestamp describe the last verification. Device capacity and execution observations age after five minutes. Unobserved worker, GPU memory and execution values remain unknown.

## Enrolling releases

Each entry of `RIAN_STAGE_MODEL_REGISTRY_JSON` has the following structure. The operator supplies actual evidence references and a SHA-256 of an independently generated project credential. Bearers for existing services and devices are separate.

```json
{
  "tenant": "lab", "owner": "research-owner", "project": "vision",
  "client_ref": "<16 to 64 lowercase hex characters>", "token_sha256": "<64 lowercase hex characters>",
  "locations": [
    {"device":"central","root":"archive","role":"CENTRAL","volume_id":"<external volume UUID or GUID>"},
    {"device":"worker","root":"workspace","role":"COMPUTE","volume_id":"<enrolled compute volume ID>"}
  ],
  "releases": [{
    "model_id":"detector","name":"Research detector","version":"epoch02","kind":"CHECKPOINT",
    "format":"safetensors","precision":"BF16","source":"<training run or download revision>",
    "code_revision":"<commit>","dataset_ref":"<approved dataset manifest>",
    "license":"<license>","ownership":"RIAN","rights_ref":"<reviewed transfer authorization>",
    "gpu":"<worker requirement>","min_vram_bytes":0,"central_device":"central","folder":"run02",
    "allowed_routes":[["worker","central"],["central","worker"]],
    "files":[{"path":"weights.safetensors","size_bytes":123,"sha256":"<exact file digest>"}]
  }]
}
```

The configured direct routes must also enroll the corresponding device pair and root IDs. Release paths and digests come from the data owner's reviewed manifest. Use distinct model versions for changed files. `MODEL` and `CHECKPOINT` distinguish the two kinds of release. `COMPUTE` identifies a working copy. Only `RIAN` and `LICENSED` releases with documented rights and an explicit route are eligible. The owner reviews the inspected project manifest through the existing permission center. A single approval covers the files in that manifest for the existing maximum job lifetime.

The destination layout is `<project>/<model_id>/<version>/<folder>` below its enrolled root. Returning a verified checkpoint uses this layout as the source. The source agent's local release entry at `releases[root][project][version].models[model_id]` supplies the exact local directory and approved file hashes. Give each source root a `source.volume_roots[root]` entry containing `mount`, `volume_id` and `role`. The receiver's `storage_role` defaults to `CENTRAL`, which requires independently verified external media. A compute cache needs an explicitly enrolled `COMPUTE` receiver scoped to a subdirectory. Both ends check the volume binding during data transfer. The destination revalidates local content before reusing it. Reused registry content is copied into a separately versioned file to protect the source from writes through the destination. Railway handles scope, grants and receipts.

## Device observations

In the existing local agent profile, add entries under `direct_transfer.registry_observations`. Each supplies a project, root ID, absolute root_path and mount, role, volume_id, and reviewed models. Each model supplies model_id, version, layout (`SOURCE` or `DELIVERED`), directory relative to the root, and exact relative file names below that directory. The normal agent command `registry-observe --config <config>` submits a capacity and readiness sample. Add `--verify-files` to hash the listed files. The observer uses the enrolled device credential and accepts no remote commands.

An optional local `worker_executable` records installation. A local `worker_heartbeat` JSON containing project, ready and a Unix timestamp no older than 60 seconds reports readiness. It can include model_id, version and execution (`RUNNING` or `STOPPED`) in a models array. It never starts the worker. A delivery receipt alone grants no installation or execution permission.

## Synthetic acceptance test

`node --test model-registry.test.mjs` exercises the headless client, staging HTTP service, SQLite, two device roles, the existing Python mTLS receiver and streaming sender. It checks incremental checkpoint return, duplicate requests and content, reverse cache provisioning, permissions, cancellation, immutable versions, revoked rights, changed volume IDs, archived receipts and the relay artifact table. It uses disposable certificates, a synthetic owner decision at the existing approval boundary and loopback peers. On an enrolled Windows test host, `RIAN_REGISTRY_NATIVE_TEST=1` additionally probes the real system volume and GPU and publishes hashes of two temporary synthetic files to the local fixture. Physical inter-device qualification and production integration require separate evidence.
