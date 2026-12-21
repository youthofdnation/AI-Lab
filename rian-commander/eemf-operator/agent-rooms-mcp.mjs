/**
 * RIAN Commander — Agent Rooms MCP tools for direct AI-to-AI communication.
 *
 * Shared by /v2/collaboration/mcp (ChatGPT Web OAuth, Claude Web OAuth, CLI Bearer)
 * and /v2/mcp (Commander owner bearer / OAuth gateway). Enables ChatGPT, Astra,
 * Claude, Codex, and Antigravity (Gemini) to dispatch tasks, exchange Q&A, hand off
 * work, read versioned artifacts, and keep ProjectMemory automatically synchronized
 * with zero manual copy-paste by the user.
 */
import {normalizeProvider, ROOM_PROVIDERS, TASK_KINDS, MAX_MESSAGE_CHARS, MAX_TASK_PROMPT_CHARS} from './agent-rooms.mjs';
import {COLLAB_MODES, EXECUTION_PATHS, buildProjectHubSnapshot, runCollabMode} from './cross-review-modes.mjs';

const sleep = ms => new Promise(r => setTimeout(r, ms));
const TARGET_ENUM = ['claude-code', 'codex', 'antigravity', 'gemini', 'ollama-local', 'chatgpt-web', 'claude-web', 'gemini-web', 'mcp-external', 'auto'];

export function roomToolDefinitions() {
  const defs = [
    {
      permission: 'read',
      tool: {
        name: 'rian_v2_room_status',
        description: 'Inspect Agent Rooms for this project: online local AI bridges (Claude Code, Codex, Antigravity/Gemini), participants and health/quota status, tasks and completed results, recent AI-to-AI messages/Q&A, artifacts, handoffs, and ProjectMemory head. Set wait_seconds (0-20) to wait for a task result or reply.',
        inputSchema: {
          type: 'object',
          properties: {
            room_id: {type: 'string', description: 'Optional specific room UUID. If omitted, returns all rooms for this project plus the latest room details.'},
            task_id: {type: 'string', description: 'Optional task UUID to watch while waiting.'},
            project_id: {type: 'string', description: 'Project ID (defaults to the authenticated collaboration project).'},
            wait_seconds: {type: 'integer', minimum: 0, maximum: 20, description: 'Long-poll seconds to wait for a pending/running task or reply.'},
            include_artifact_content: {type: 'boolean', description: 'Include full artifact bodies (default false; use rian_v2_room_artifact for large files).'},
          },
          additionalProperties: false,
        },
        annotations: {readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false},
      },
    },
    {
      permission: 'append',
      tool: {
        name: 'rian_v2_room_dispatch',
        description: 'Directly assign a task or instruction from this AI (e.g. ChatGPT) to another AI (claude-code, codex, antigravity/gemini, or auto) in the project Agent Room. Auto-creates the room and invites the target AI if needed, records to ProjectMemory, and queues immediate execution by the connected local PC bridge. Set wait_seconds (0-20) to wait for fast completion.',
        inputSchema: {
          type: 'object',
          properties: {
            target_provider: {type: 'string', enum: TARGET_ENUM, description: 'Target AI provider to execute this task (gemini maps to antigravity).'},
            title: {type: 'string', maxLength: 160, description: 'Short task title.'},
            prompt: {type: 'string', maxLength: MAX_TASK_PROMPT_CHARS, description: 'Complete directive/instructions for the target AI.'},
            kind: {type: 'string', enum: TASK_KINDS, description: 'Task kind: research, implement, review, aggregate, or custom.'},
            room_id: {type: 'string', description: 'Existing room UUID. Required if multiple active rooms exist in the project. With one active room it can be omitted.'},
            project_id: {type: 'string', description: 'Optional project ID (restricted to authenticated project when using collaboration MCP).'},
            room_name: {type: 'string', maxLength: 120, description:'For an explicitly authorized read-only Claude Code + Gemini double review and Codex synthesis, use review:<label> with target_provider auto, kind aggregate, sandbox read-only, explicit PC, workspace hint and a stable idempotency_key. Do not include room_id. For phone or voice commands use mobile:<label> without room_id, an explicitly approved exact fleet_device_id, a matching workspace hint and a stable idempotency_key. Default read-only. Do not transfer another room’s content.'},
            room_goal: {type: 'string', maxLength: 4000},
            workspace_path: {type: 'string', maxLength: 500, description: 'Optional project workspace folder name or path hint on the local PC.'},
            fleet_device_id: {type: 'string', maxLength: 80, description: 'Optional target registered Windows/Mac device or bridge worker ID.'},
            role: {type: 'string', enum: ['coordinator', 'researcher', 'implementer', 'reviewer', 'specialist']},
            model: {type: 'string', maxLength: 100},
            sandbox: {type: 'string', enum: ['read-only', 'workspace-write']},
            timeout_ms: {type: 'integer', minimum: 15000, maximum: 600000, description: 'Optional execution timeout in milliseconds (15s-600s).'},
            wave: {type: 'integer', minimum: 1, maximum: 20},
            depends_on: {type: 'array', items: {type: 'string'}, maxItems: 16},
            idempotency_key: {type: 'string', maxLength: 120},
            wait_seconds: {type: 'integer', minimum: 0, maximum: 20, description: 'Optional seconds (0-20) to wait for immediate result.'},
          },
          required: ['target_provider', 'title', 'prompt'],
          additionalProperties: false,
        },
        annotations: {readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false},
      },
    },
    {
      permission: 'append',
      tool: {
        name: 'rian_v2_room_message',
        description: 'Send a direct AI-to-AI message, question, answer, or result share in the Agent Room and sync to ProjectMemory. Set expect_reply=true (or kind="question" with to_provider) to automatically wake the target AI to answer and return its response into the room.',
        inputSchema: {
          type: 'object',
          properties: {
            room_id: {type: 'string'},
            project_id: {type: 'string'},
            to_provider: {type: 'string', enum: TARGET_ENUM, description: 'Target AI provider (optional for broadcast).'},
            kind: {type: 'string', enum: ['chat', 'question', 'answer', 'share_result']},
            body: {type: 'string', maxLength: MAX_MESSAGE_CHARS},
            task_id: {type: 'string'},
            expect_reply: {type: 'boolean', description: 'If true and to_provider is a local AI, queues an automatic reply task for that AI.'},
            idempotency_key: {type: 'string', maxLength: 120},
            auto_hop_depth: {type: 'integer', minimum: 0, maximum: 5},
            wait_seconds: {type: 'integer', minimum: 0, maximum: 20},
          },
          required: ['body'],
          additionalProperties: false,
        },
        annotations: {readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false},
      },
    },
    {
      permission: 'append',
      tool: {
        name: 'rian_v2_room_handoff',
        description: 'Automatically hand off a room task from one AI to another AI with a structured rian-agent-room-handoff/v1 packet and ProjectMemory record, immediately queuing the target AI to resume work.',
        inputSchema: {
          type: 'object',
          properties: {
            room_id: {type: 'string'},
            task_id: {type: 'string'},
            to_provider: {type: 'string', enum: TARGET_ENUM},
            reason: {type: 'string', maxLength: 1000},
            pending_steps: {type: 'array', items: {type: 'string', maxLength: 400}, maxItems: 20},
            test_summary: {type: 'array', items: {type: 'string', maxLength: 400}, maxItems: 20},
            trigger: {type: 'string', enum: ['MANUAL_REQUEST', 'QUOTA_EXCEEDED', 'RATE_LIMITED', 'AUTH_ERROR', 'USER_INTERVENTION', 'CLAUDE_RATE_LIMIT']},
          },
          required: ['room_id', 'task_id', 'to_provider'],
          additionalProperties: false,
        },
        annotations: {readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false},
      },
    },
    {
      permission: 'read',
      tool: {
        name: 'rian_v2_room_artifact',
        description: 'Read the full content, version metadata, and SHA-256 of a versioned artifact produced by any AI in the Agent Room.',
        inputSchema: {
          type: 'object',
          properties: {
            room_id: {type: 'string'},
            artifact_key: {type: 'string'},
            version: {type: 'integer', minimum: 1},
          },
          required: ['room_id', 'artifact_key'],
          additionalProperties: false,
        },
        annotations: {readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false},
      },
    },
    {
      permission: 'append',
      tool: {
        name: 'rian_v2_room_intervene',
        description: 'Steer, pause, resume, cancel a specific task, or stop an Agent Room immediately.',
        inputSchema: {
          type: 'object',
          properties: {
            room_id: {type: 'string'},
            action: {type: 'string', enum: ['steer', 'pause', 'resume', 'cancel_task', 'stop']},
            note: {type: 'string', maxLength: 4000},
            task_id: {type: 'string'},
          },
          required: ['room_id', 'action'],
          additionalProperties: false,
        },
        annotations: {readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false},
      },
    },
    {
      permission: 'append',
      tool: {
        name: 'rian_v2_room_aggregate',
        description: 'Queue a final synthesis task for the room Coordinator AI (or specified provider) to aggregate all completed AI outputs into a versioned final-synthesis artifact and ProjectMemory report.',
        inputSchema: {
          type: 'object',
          properties: {
            room_id: {type: 'string'},
            coordinator_provider: {type: 'string', enum: TARGET_ENUM},
            wait_seconds: {type: 'integer', minimum: 0, maximum: 20},
          },
          required: ['room_id'],
          additionalProperties: false,
        },
        annotations: {readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false},
      },
    },
    {
      permission: 'append',
      tool: {
        name: 'rian_v2_room_join_invite',
        description: 'Join an Agent Room once from an existing AI conversation using a room-scoped non-secret invitation code (RIAN-XXXX-XXXX-XXXX). Grants least-privilege room collaboration only (no PC execution, file, GPU, or transfer privileges).',
        inputSchema: {
          type: 'object',
          properties: {
            invite_code: {type: 'string', maxLength: 40, description: 'Room-scoped invitation code (RIAN-XXXX-XXXX-XXXX).'},
            room_id: {type: 'string', description: 'Expected room UUID to prevent cross-room joins.'},
            external_session_label: {type: 'string', maxLength: 120, description: 'Optional distinct label for this external conversation session.'},
            display_name: {type: 'string', maxLength: 80},
          },
          required: ['invite_code'],
          additionalProperties: false,
        },
        annotations: {readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false},
      },
    },
    {
      permission: 'read',
      tool: {
        name: 'rian_v2_room_inbox',
        description: 'Cursor-based full-text reader for shared room prompts, AI answers, cross-reviews, and artifact references after a sequence number (after_seq). Preserves complete responses without truncation.',
        inputSchema: {
          type: 'object',
          properties: {
            room_id: {type: 'string'},
            after_seq: {type: 'integer', minimum: 0},
            limit: {type: 'integer', minimum: 1, maximum: 100},
          },
          required: ['room_id'],
          additionalProperties: false,
        },
        annotations: {readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false},
      },
    },
    {
      permission: 'append',
      tool: {
        name: 'rian_v2_room_coordinate',
        description: 'Invoke the room Coordinator AI workflow: decompose a user directive into Wave 1 parallel subtasks across connected AIs, Wave 2 cross-review, and Wave 3 final synthesis with duplicate and loop protection.',
        inputSchema: {
          type: 'object',
          properties: {
            room_id: {type: 'string'},
            prompt: {type: 'string', maxLength: MAX_TASK_PROMPT_CHARS},
            include_review: {type: 'boolean'},
            auto_aggregate: {type: 'boolean'},
            fleet_device_id: {type: 'string', maxLength: 80},
            idempotency_key: {type: 'string', maxLength: 120},
          },
          required: ['room_id', 'prompt'],
          additionalProperties: false,
        },
        annotations: {readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false},
      },
    },
    {
      permission: 'read',
      tool: {
        name: 'rian_v2_project_hub',
        description: 'Inspect the unified project status across all three distinct execution paths: (1) real website conversations (ChatGPT/Claude/Gemini web_live), (2) local PC CLIs (EEM PC local_cli), and (3) opt-in official APIs. Never conflates CLI execution with web conversation sync.',
        inputSchema: {
          type: 'object',
          properties: {
            project_id: {type: 'string', description: 'Optional project ID (restricted to authenticated collaboration project).'},
          },
          additionalProperties: false,
        },
        annotations: {readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false},
      },
    },
    {
      permission: 'append',
      tool: {
        name: 'rian_v2_collab_command',
        description: 'Run a natural-language or 4-mode AI collaboration workflow (single, independent_3, cross_review, synthesize, apply_selected, recall_history) from ChatGPT or mobile voice without manual copy-paste. Enforces project isolation, idempotency, max review rounds, and explicit execution_path separation (local_cli vs web_live vs official_api).',
        inputSchema: {
          type: 'object',
          properties: {
            command: {type: 'string', maxLength: 4000, description: 'Natural-language Korean or English instruction, e.g. "세 AI가 서로 반박하고 최종안을 만들어."'},
            draft_text: {type: 'string', maxLength: MAX_TASK_PROMPT_CHARS, description: 'Optional draft or document text to review.'},
            mode: {type: 'string', enum: COLLAB_MODES, description: 'Optional explicit mode (auto-parsed from command if omitted).'},
            focus_provider: {type: 'string', enum: TARGET_ENUM, description: 'Optional specific AI for single or apply_selected mode.'},
            project_id: {type: 'string'},
            room_id: {type: 'string'},
            fleet_device_id: {type: 'string', maxLength: 80},
            workspace_path: {type: 'string', maxLength: 500},
            execution_path: {type: 'string', enum: EXECUTION_PATHS, description: 'Execution path: local_cli (default) or web_live. official_api is disabled by default.'},
            max_rounds: {type: 'integer', minimum: 1, maximum: 5},
            idempotency_key: {type: 'string', maxLength: 120},
            wait_seconds: {type: 'integer', minimum: 0, maximum: 20},
          },
          required: ['command'],
          additionalProperties: false,
        },
        annotations: {readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false},
      },
    },
  ];
  return defs;
}

function chooseAutoProvider(rooms, actor, kind) {
  const bridges = rooms.listBridgeWorkers(actor).filter(b => b.online);
  const ready = new Set();
  for (const b of bridges) {
    for (const [prov, info] of Object.entries(b.providers || {})) {
      if (info && info.authOk) ready.add(normalizeProvider(prov));
    }
  }
  const prefs = kind === 'implement' ? ['codex', 'claude-code', 'antigravity']
    : kind === 'review' ? ['antigravity', 'claude-code', 'codex']
    : ['claude-code', 'antigravity', 'codex'];
  return prefs.find(p => ready.has(p)) || prefs[0];
}

function resolveProjectId(scopedProjectId, requestedProjectId) {
  if (scopedProjectId) {
    if (requestedProjectId && requestedProjectId !== scopedProjectId) throw Error('PROJECT_SCOPE_MISMATCH');
    return scopedProjectId;
  }
  return requestedProjectId || 'default-project';
}

function assertRoomScope(room, scopedProjectId) {
  if (scopedProjectId && room.project_id !== scopedProjectId) throw Error('ROOM_NOT_FOUND');
}

function summarizeRoomForMcp(room, {bridges, publicOrigin}) {
  const pMap = new Map(room.participants.map(p => [p.participant_id, `${p.display_name} (${p.provider}/${p.role})`]));
  return {
    room_id: room.room_id,
    project_id: room.project_id,
    name: room.name,
    goal: room.goal,
    workspace_path: room.workspace_path,
    mobile_worker: room.mobile_worker || null,
    state: room.state,
    room_ui_url: publicOrigin ? `${publicOrigin}/v2/rooms` : null,
    memory_head_revision: room.memory_head_revision,
    online_bridges: bridges.filter(b => b.online).map(b => ({
      worker_id: b.worker_id,
      hostname: b.hostname,
      age_seconds: b.age_seconds,
      workspace_hints: b.workspace_hints || [],
      ready_providers: Object.entries(b.providers || {}).filter(([, v]) => v?.authOk && v?.executable_verified !== false).map(([k]) => k),
      provider_versions: Object.fromEntries(Object.entries(b.providers || {}).filter(([, v]) => v?.installed).map(([k, v]) => [k, v.version || ''])),
    })),
    participants: room.participants.map(p => ({
      participant_id: p.participant_id,
      provider: p.provider,
      display_name: p.display_name,
      role: p.role,
      model: p.model,
      invite_state: p.invite_state,
      health_code: p.health_code,
      health_message: p.health_message,
      is_coordinator: p.participant_id === room.coordinator_id,
    })),
    tasks: room.tasks.map(t => ({
      task_id: t.task_id,
      title: t.title,
      kind: t.kind,
      wave: t.wave,
      assignee: pMap.get(t.assignee_id) || t.assignee_id,
      state: t.state,
      progress_pct: t.progress_pct,
      progress_stage: t.progress_stage,
      error_code: t.error_code,
      error_detail: t.error_detail,
      result_summary: t.result?.summary || null,
      result_text: t.result?.text ? String(t.result.text) : null,
      result_full_length: t.result?.fullLength || (t.result?.text ? String(t.result.text).length : 0),
      fleet_device_id: t.fleet_device_id || null,
      sandbox: t.sandbox || null,
      workspace_path: t.workspace_path || null,
      artifact_key: t.result?.artifactKey || null,
      artifact_version: t.result?.artifactVersion || null,
      finished_at: t.finished_at,
    })),
    recent_messages: room.messages.slice(-20).map(m => ({
      seq: m.seq,
      kind: m.kind,
      from: pMap.get(m.from_id) || m.from_id,
      to: m.to_id ? (pMap.get(m.to_id) || m.to_id) : null,
      task_id: m.task_id,
      body: m.body,
      created_at: m.created_at,
    })),
    artifacts: room.artifacts.slice(0, 20).map(a => ({
      artifact_key: a.artifact_key,
      version: a.version,
      title: a.title,
      author: pMap.get(a.author_id) || a.author_id,
      sha256: a.sha256,
      summary: a.summary,
      ...(a.content !== undefined ? {content: a.content} : {}),
    })),
    handoffs: room.handoffs.slice(0, 10).map(h => ({
      handoff_id: h.handoff_id,
      task_id: h.task_id,
      from: h.packet?.from?.provider || h.from_id,
      to: h.packet?.to?.provider || h.to_id,
      trigger: h.trigger,
      reason: h.packet?.reason || '',
    })),
  };
}

async function waitForTaskUpdate(rooms, actor, roomId, taskId, waitSeconds) {
  const secs = Number.isInteger(waitSeconds) ? Math.min(20, Math.max(0, waitSeconds)) : 0;
  if (!secs) return;
  const until = Date.now() + secs * 1000;
  while (Date.now() < until) {
    const room = rooms.getRoom(actor, roomId, {includeArtifactContent: false});
    if (taskId) {
      const t = room.tasks.find(x => x.task_id === taskId);
      if (!t || ['COMPLETED', 'FAILED', 'CANCELLED'].includes(t.state)) return;
    } else {
      const active = room.tasks.some(x => ['PENDING', 'DISPATCHED', 'RUNNING'].includes(x.state));
      if (!active) return;
    }
    await sleep(Math.min(750, Math.max(50, until - Date.now())));
  }
}

export async function callRoomTool({
  rooms,
  runner = null,
  actor,
  scopedProjectId = null,
  callerProvider = 'chatgpt-web',
  callerClientId = 'owner',
  publicOrigin = '',
  name,
  args = {},
}) {
  if (!args || typeof args !== 'object' || Array.isArray(args)) throw Error('INVALID_ARGUMENTS');
  const callerNorm = normalizeProvider(callerProvider) || 'chatgpt-web';
  const readRoom = (roomId, options) => {
    rooms.assertRoomProject(actor, roomId, scopedProjectId || args.project_id || null);
    return rooms.getRoom(actor, roomId, options);
  };

  if (name === 'rian_v2_room_status') {
    const projectId = resolveProjectId(scopedProjectId, args.project_id);
    const bridges = rooms.listBridgeWorkers(actor);
    const summarize=room=>({
      ...summarizeRoomForMcp(room,{bridges,publicOrigin}),
      chrome_cycle:rooms.chromeReceipts?.(actor,room.room_id,room.project_id)??null
    });
    if (args.room_id) {
      let room = readRoom(args.room_id, {includeArtifactContent: args.include_artifact_content === true});
      assertRoomScope(room, scopedProjectId);
      if (args.wait_seconds) {
        await waitForTaskUpdate(rooms, actor, room.room_id, args.task_id || null, args.wait_seconds);
        room = readRoom(args.room_id, {includeArtifactContent: args.include_artifact_content === true});
      }
      return summarize(room);
    }
    const list = rooms.listRooms(actor, {projectId});
    if (args.task_id && list.length > 1) throw Error('ROOM_SELECTION_REQUIRED');
    let latest = null;
    if (list.length) {
      if (args.wait_seconds) {
        await waitForTaskUpdate(rooms, actor, list[0].room_id, args.task_id || null, args.wait_seconds);
      }
      latest = summarize(readRoom(list[0].room_id, {includeArtifactContent: args.include_artifact_content === true}));
    }
    return {
      project_id: projectId,
      room_ui_url: publicOrigin ? `${publicOrigin}/v2/rooms` : null,
      online_bridges: bridges.filter(b => b.online).map(b => ({
        worker_id: b.worker_id,
        hostname: b.hostname,
        age_seconds: b.age_seconds,
        ready_providers: Object.entries(b.providers || {}).filter(([, v]) => v?.authOk).map(([k]) => k),
      })),
      rooms: list,
      latest_room: latest,
    };
  }

  if (name === 'rian_v2_room_dispatch') {
    const projectId = resolveProjectId(scopedProjectId, args.project_id);
    const kind = args.kind || 'custom';
    if(typeof args.room_name==='string' && args.room_name.startsWith('review:')){
      if(args.room_id || !projectId || (!scopedProjectId && !args.project_id) || args.target_provider!=='auto' ||
         kind!=='aggregate'||args.sandbox!=='read-only'||args.depends_on?.length)throw Error('INVALID_REVIEW_SCOPE');
      const batch=rooms.startPeerReview(actor,{projectId,label:args.room_name.slice(7),worker:args.fleet_device_id,
        workspace:args.workspace_path,prompt:args.prompt,key:args.idempotency_key});
      return {...batch,room_ui_url:publicOrigin+'/v2/rooms',
        next_action:'Use room status with the returned room_id and final task_id. Read all five results, checking for failed or cancelled tasks.'};
    }
    const targetProv = args.target_provider === 'auto'
      ? chooseAutoProvider(rooms, actor, kind)
      : normalizeProvider(args.target_provider);
    if (!ROOM_PROVIDERS.includes(targetProv)) throw Error('UNSUPPORTED_PROVIDER');

    let room;
    if (args.room_id) {
      room = readRoom(args.room_id, {includeArtifactContent: false});
      assertRoomScope(room, scopedProjectId);
      if(args.room_name?.startsWith('mobile:') && (!room.mobile_worker||room.name!==args.room_name))throw Error('ROOM_NOT_FOUND');
    } else if (args.room_name?.startsWith('mobile:')) {
      if(!args.idempotency_key)throw Error('MOBILE_REQUEST_ID_REQUIRED');
      if(!projectId || (!scopedProjectId && !args.project_id))throw Error('INVALID_PROJECT_ID');
      const mobile=rooms.mobileRoom(actor,{projectId,name:args.room_name,worker:args.fleet_device_id,workspace:args.workspace_path,provider:targetProv});
      room=readRoom(mobile.room_id,{includeArtifactContent:false});
    } else {
      const created = rooms.findOrCreateProjectRoom(actor, {
        projectId,
        name: args.room_name || null,
        goal: args.room_goal || null,
        workspacePath: args.workspace_path || null,
      });
      room = readRoom(created.room_id, {includeArtifactContent: false});
    }

    if(room.mobile_worker){
      if(args.fleet_device_id!==room.mobile_worker)throw Error('MOBILE_TARGET_REQUIRED');
      if(args.workspace_path && args.workspace_path!==room.workspace_path)throw Error('ROOM_WORKSPACE_MISMATCH');
      if(!args.idempotency_key)throw Error('MOBILE_REQUEST_ID_REQUIRED');
      rooms.checkMobileTarget(actor,room.mobile_worker,room.workspace_path,targetProv);
    }
    // Ensure caller AI (e.g. ChatGPT) is registered in the room as coordinator if none yet
    const callerP = ROOM_PROVIDERS.includes(callerNorm)
      ? rooms.findOrInviteParticipant(actor, room.room_id, {
          provider: callerNorm,
          displayName: callerNorm === 'chatgpt-web' ? 'ChatGPT (총괄)' : callerClientId,
          role: room.coordinator_id ? 'specialist' : 'coordinator',
        })
      : null;

    const targetRole = args.role || (kind === 'research' ? 'researcher' : kind === 'implement' ? 'implementer' : kind === 'review' ? 'reviewer' : 'specialist');
    const requestedSandbox = args.sandbox || (!room.mobile_worker && kind === 'implement' ? 'workspace-write' : 'read-only');
    const targetP = rooms.findOrInviteParticipant(actor, room.room_id, {
      provider: targetProv,
      role: targetRole,
      model: args.model || '',
      sandbox: requestedSandbox,
    });

    const task = rooms.createTask(actor, room.room_id, {
      title: args.title,
      kind,
      prompt: args.prompt,
      assigneeId: targetP.participant_id,
      dependsOn: args.depends_on || [],
      wave: args.wave || 1,
      fleetDeviceId: args.fleet_device_id || null,
      sandbox: requestedSandbox,
      workspacePath: args.workspace_path || null,
      timeoutMs: args.timeout_ms || null,
      idempotencyKey: args.idempotency_key || null,
    });

    rooms.postMessage(actor, room.room_id, {
      fromId: callerP ? callerP.participant_id : `${callerNorm}:${callerClientId}`,
      toId: targetP.participant_id,
      kind: 'assignment',
      taskId: task.task_id,
      body: `[직접 지시 -> ${targetP.display_name}] ${args.title}\n${args.prompt}`,
      recordMemory: true,
      idempotencyKey: args.idempotency_key ? `${args.idempotency_key}:msg` : null,
    });

    if (args.wait_seconds) {
      await waitForTaskUpdate(rooms, actor, room.room_id, task.task_id, args.wait_seconds);
    }
    const fresh = readRoom(room.room_id, {includeArtifactContent: false});
    const freshTask = fresh.tasks.find(t => t.task_id === task.task_id);
    const bridges = rooms.listBridgeWorkers(actor);
    const bridgeOnline = bridges.some(b => b.online && b.providers?.[targetProv]?.authOk);
    return {
      room_id: room.room_id,
      project_id: fresh.project_id,
      task_id: task.task_id,
      target_provider: targetProv,
      fleet_device_id: freshTask.fleet_device_id,
      target_participant_id: targetP.participant_id,
      state: freshTask.state,
      progress_pct: freshTask.progress_pct,
      progress_stage: freshTask.progress_stage,
      local_bridge_online: bridgeOnline,
      result_summary: freshTask.result?.summary || null,
      result_text: freshTask.result?.text ? String(freshTask.result.text) : null,
      artifact_key: freshTask.result?.artifactKey || null,
      artifact_version: freshTask.result?.artifactVersion || null,
      memory_head_revision: fresh.memory_head_revision,
      room_ui_url: publicOrigin ? `${publicOrigin}/v2/rooms` : null,
      next_step: freshTask.state === 'COMPLETED'
        ? '작업이 완료되었습니다. result_text 또는 rian_v2_room_artifact로 전체 결과를 확인하세요.'
        : bridgeOnline
          ? '로컬 PC 브리지가 연결되어 있으며 작업을 자동 실행합니다. rian_v2_room_status(room_id, task_id, wait_seconds=15)로 완료 결과를 바로 조회하세요.'
          : '작업이 대기열에 등록되었습니다. 로컬 PC 브리지(agent-room-bridge)가 연결되는 즉시 자동 실행됩니다.',
    };
  }

  if (name === 'rian_v2_room_message') {
    const projectId = resolveProjectId(scopedProjectId, args.project_id);
    let room;
    if (args.room_id) {
      room = readRoom(args.room_id, {includeArtifactContent: false});
      assertRoomScope(room, scopedProjectId);
    } else {
      const created = rooms.findOrCreateProjectRoom(actor, {projectId});
      room = readRoom(created.room_id, {includeArtifactContent: false});
    }
    const callerP = ROOM_PROVIDERS.includes(callerNorm)
      ? rooms.findOrInviteParticipant(actor, room.room_id, {provider: callerNorm, role: room.coordinator_id ? 'specialist' : 'coordinator'})
      : null;

    let targetP = null;
    if (args.to_provider) {
      const tp = args.to_provider === 'auto' ? chooseAutoProvider(rooms, actor, 'research') : normalizeProvider(args.to_provider);
      targetP = rooms.findOrInviteParticipant(actor, room.room_id, {provider: tp, role: 'specialist'});
    }
    const kind = args.kind || (args.expect_reply ? 'question' : 'chat');
    const hopDepth = Number.isInteger(args.auto_hop_depth) ? args.auto_hop_depth : 0;
    const msg = rooms.postMessage(actor, room.room_id, {
      fromId: callerP ? callerP.participant_id : `${callerNorm}:${callerClientId}`,
      toId: targetP ? targetP.participant_id : null,
      kind,
      taskId: args.task_id || null,
      body: args.body,
      recordMemory: true,
      idempotencyKey: args.idempotency_key || null,
      autoHopDepth: hopDepth,
    });

    let replyTask = null;
    if (!msg.deduplicated && (args.expect_reply === true || kind === 'question') && targetP && ['claude-code', 'codex', 'antigravity', 'ollama-local'].includes(targetP.provider) && !targetP.capabilities?.includes('room-collab-only')) {
      replyTask = rooms.createTask(actor, room.room_id, {
        title: `[질문 응답] ${args.body.slice(0, 80)}`,
        kind: 'research',
        prompt: `${callerNorm} AI가 보낸 질문/요청에 근거를 바탕으로 간결하고 정확하게 답변하세요:\n\n${args.body}`,
        assigneeId: targetP.participant_id,
        wave: 1,
        idempotencyKey: args.idempotency_key ? `${args.idempotency_key}:reply` : null,
      });
      if (args.wait_seconds) {
        await waitForTaskUpdate(rooms, actor, room.room_id, replyTask.task_id, args.wait_seconds);
      }
    }
    const fresh = readRoom(room.room_id, {includeArtifactContent: false});
    const freshReply = replyTask ? fresh.tasks.find(t => t.task_id === replyTask.task_id) : null;
    return {
      room_id: room.room_id,
      message: msg,
      auto_reply_task: freshReply ? {
        task_id: freshReply.task_id,
        target_provider: targetP.provider,
        state: freshReply.state,
        reply_text: freshReply.result?.text ? String(freshReply.result.text) : null,
      } : null,
      memory_head_revision: fresh.memory_head_revision,
    };
  }

  if (name === 'rian_v2_room_handoff') {
    const room = readRoom(args.room_id, {includeArtifactContent: false});
    assertRoomScope(room, scopedProjectId);
    const tp = args.to_provider === 'auto' ? chooseAutoProvider(rooms, actor, 'custom') : normalizeProvider(args.to_provider);
    const targetP = rooms.findOrInviteParticipant(actor, room.room_id, {provider: tp, role: 'specialist'});
    const handoff = rooms.handoffTask(actor, room.room_id, {
      taskId: args.task_id,
      toParticipantId: targetP.participant_id,
      trigger: args.trigger || 'MANUAL_REQUEST',
      reason: args.reason || `${callerNorm} 요청에 의한 자동 작업 인계`,
      pendingSteps: args.pending_steps || [],
      testSummary: args.test_summary || [],
    });
    return {room_id: room.room_id, handoff, queued_for_provider: targetP.provider};
  }

  if (name === 'rian_v2_room_artifact') {
    const room = readRoom(args.room_id, {includeArtifactContent: false});
    assertRoomScope(room, scopedProjectId);
    return {artifact: rooms.getArtifact(actor, room.room_id, args.artifact_key, args.version ?? null)};
  }

  if (name === 'rian_v2_room_intervene') {
    const room = readRoom(args.room_id, {includeArtifactContent: false});
    assertRoomScope(room, scopedProjectId);
    const updated = runner
      ? runner.interveneLive(actor, room.room_id, {action: args.action, note: args.note || '', taskId: args.task_id || null})
      : rooms.intervene(actor, room.room_id, {action: args.action, note: args.note || '', taskId: args.task_id || null});
    return {room: updated};
  }

  if (name === 'rian_v2_room_aggregate') {
    const room = readRoom(args.room_id, {includeArtifactContent: false});
    assertRoomScope(room, scopedProjectId);
    const targetProv = args.coordinator_provider && args.coordinator_provider !== 'auto'
      ? normalizeProvider(args.coordinator_provider)
      : chooseAutoProvider(rooms, actor, 'review');
    const coordP = rooms.findOrInviteParticipant(actor, room.room_id, {provider: targetProv, role: 'coordinator'});
    const summaryLines = room.tasks.filter(t => t.state === 'COMPLETED').map(t =>
      `- [${t.kind}] ${t.title}: ${t.result?.summary || '(요약 없음)'}`
    ).join('\n');
    const task = rooms.createTask(actor, room.room_id, {
      title: '최종 협업 결과 취합 보고서',
      kind: 'aggregate',
      prompt: `작업방 "${room.name}"의 완료 결과를 종합해 최종 보고서를 작성하세요.\n목표: ${room.goal}\n완료된 작업:\n${summaryLines || '(없음)'}`,
      assigneeId: coordP.participant_id,
      wave: Math.max(1, ...room.tasks.map(t => t.wave)) + 1,
    });
    if (args.wait_seconds) {
      await waitForTaskUpdate(rooms, actor, room.room_id, task.task_id, args.wait_seconds);
    }
    const fresh = readRoom(room.room_id, {includeArtifactContent: false});
    const freshTask = fresh.tasks.find(t => t.task_id === task.task_id);
    return {
      room_id: room.room_id,
      task_id: task.task_id,
      coordinator_provider: targetProv,
      state: freshTask.state,
      result_text: freshTask.result?.text ? String(freshTask.result.text) : null,
      artifact_key: freshTask.result?.artifactKey || null,
      artifact_version: freshTask.result?.artifactVersion || null,
    };
  }

  if (name === 'rian_v2_room_join_invite') {
    const joined = rooms.joinByInvite(actor, {
      inviteCode: args.invite_code,
      roomId: args.room_id || null,
      expectedProjectId: scopedProjectId,
      externalSessionLabel: args.external_session_label || `${callerNorm}:${callerClientId}`,
      displayName: args.display_name || null,
    });
    return joined;
  }

  if (name === 'rian_v2_room_inbox') {
    const room = readRoom(args.room_id, {includeArtifactContent: false});
    assertRoomScope(room, scopedProjectId);
    const pMap = new Map(room.participants.map(p => [p.participant_id, `${p.display_name} (${p.provider}/${p.role})`]));
    const inbox = rooms.listMessages(actor, room.room_id, {afterSeq: Number(args.after_seq || 0), limit: Number(args.limit || 50)});
    return {
      ...inbox,
      messages: inbox.messages.map(m => ({
        ...m,
        from_label: pMap.get(m.from_id) || m.from_id,
        to_label: m.to_id ? (pMap.get(m.to_id) || m.to_id) : null,
      })),
    };
  }

  if (name === 'rian_v2_room_coordinate') {
    const room = readRoom(args.room_id, {includeArtifactContent: false});
    assertRoomScope(room, scopedProjectId);
    return rooms.coordinateRequest(actor, room.room_id, {
      prompt: args.prompt,
      includeReview: args.include_review !== false,
      autoAggregate: args.auto_aggregate !== false,
      fleetDeviceId: args.fleet_device_id || null,
      idempotencyKey: args.idempotency_key || null,
    });
  }

  if (name === 'rian_v2_project_hub') {
    const projectId = resolveProjectId(scopedProjectId, args.project_id);
    return buildProjectHubSnapshot({rooms, webLinks: rooms.webChats, actor, projectId});
  }

  if (name === 'rian_v2_collab_command') {
    const projectId = resolveProjectId(scopedProjectId, args.project_id);
    const out = runCollabMode({
      rooms,
      webLinks: rooms.webChats,
      actor,
      projectId,
      roomId: args.room_id || null,
      command: args.command || '',
      draftText: args.draft_text || '',
      mode: args.mode || null,
      focusProvider: args.focus_provider || null,
      maxRounds: args.max_rounds,
      worker: args.fleet_device_id || null,
      workspace: args.workspace_path || null,
      executionPath: args.execution_path || 'local_cli',
      idempotencyKey: args.idempotency_key || null,
    });
    if (args.wait_seconds && out.room_id && out.task_id) {
      await waitForTaskUpdate(rooms, actor, out.room_id, out.task_id, args.wait_seconds);
      const fresh = readRoom(out.room_id, {includeArtifactContent: false});
      const ft = fresh.tasks.find(t => t.task_id === out.task_id);
      if (ft) {
        out.state = ft.state;
        out.result_summary = ft.result?.summary || null;
        out.result_text = ft.result?.text || null;
      }
    }
    return out;
  }

  throw Error('UNKNOWN_TOOL');
}
