/**
 * RIAN Commander — Agent Rooms parallel wave orchestrator.
 *
 * Coordinates multi-AI task distribution, parallel execution, live progress
 * tracking, inter-AI result sharing, automatic ProjectMemory sync, versioned
 * artifacts, quota/auth error handling, AI-to-AI handoff, user mid-flight
 * intervention/cancellation, and automatic final result aggregation by the
 * designated Coordinator AI.
 */
import {createDefaultAdapterRegistry} from './agent-room-adapters.mjs';

export class AgentRoomRunner {
  #rooms;
  #adapters;
  #activeControllers = new Map(); // roomId -> Map<taskId, AbortController>
  #roomAborts = new Map();        // roomId -> AbortController

  constructor({rooms, adapters = null}) {
    this.#rooms = rooms;
    this.#adapters = adapters || createDefaultAdapterRegistry();
  }

  get adapters() { return this.#adapters; }

  #getAdapter(provider) {
    const adapter = this.#adapters.get(provider);
    if (!adapter) throw Error(`ADAPTER_NOT_FOUND:${provider}`);
    return adapter;
  }

  probeAndSyncParticipants(actor, roomId) {
    const state = this.#rooms.getRoom(actor, roomId);
    const probes = [];
    for (const p of state.participants) {
      const adapter = this.#adapters.get(p.provider);
      const res = adapter ? adapter.probe() : {installed: false, authOk: false, healthCode: 'CLI_UNAVAILABLE', message: '미지원 공급자'};
      const inviteState = res.authOk ? 'JOINED' : (res.healthCode === 'AUTH_ERROR' ? 'AUTH_ERROR' : 'ERROR');
      this.#rooms.joinParticipant(actor, roomId, p.participant_id, {
        cliVersion: res.version || '',
        healthCode: res.healthCode,
        healthMessage: res.message || '',
      });
      probes.push({participant_id: p.participant_id, provider: p.provider, invite_state: inviteState, ...res});
    }
    return probes;
  }

  /**
   * Automatically distributes tasks across room participants by role (or uses
   * explicit task definitions). Ensures every task has a clear wave & assignee.
   */
  autoDistributeTasks(actor, roomId, {objective, tasks = null} = {}) {
    const room = this.#rooms.getRoom(actor, roomId);
    const active = room.participants.filter(p => p.invite_state !== 'REMOVED');
    if (!active.length) throw Error('NO_PARTICIPANTS_IN_ROOM');

    const byRole = role => active.find(p => p.role === role);
    const coordinator = active.find(p => p.participant_id === room.coordinator_id) || byRole('coordinator') || active[0];
    if (!room.coordinator_id) {
      this.#rooms.setCoordinator(actor, roomId, coordinator.participant_id);
    }

    const specs = Array.isArray(tasks) && tasks.length ? tasks : [
      {
        title: '프로젝트 현황 및 요구사항 조사',
        kind: 'research',
        wave: 1,
        assigneeId: (byRole('researcher') || active[0]).participant_id,
        prompt: `역할: 조사 담당 AI.\n프로젝트 목표: ${objective || room.goal}\n작업 디렉토리의 파일과 테스트 구조를 조사하고 핵심 요구사항, 수정 대상 파일, 검증 기준을 간결하게 정리하세요.`,
      },
      {
        title: '핵심 기능 구현 및 단위 테스트 보강',
        kind: 'implement',
        wave: 1,
        assigneeId: (byRole('implementer') || active[1] || active[0]).participant_id,
        prompt: `역할: 구현 담당 AI.\n프로젝트 목표: ${objective || room.goal}\n합성 프로젝트에 요구된 기능을 구현하고 테스트를 실행해 결과를 보고하세요.`,
      },
      {
        title: '구현 결과 독립 검수 및 품질 검증',
        kind: 'review',
        wave: 2,
        assigneeId: (byRole('reviewer') || active[2] || coordinator).participant_id,
        prompt: `역할: 검수 담당 AI.\n프로젝트 목표: ${objective || room.goal}\n선행 조사·구현 결과와 실제 코드·테스트를 독립 검수하고 결함 여부와 최종 승인 의견을 보고하세요.`,
      },
    ];

    const created = [];
    for (const s of specs) {
      const assigneeId = s.assigneeId || (byRole(s.role) || active[0]).participant_id;
      const task = this.#rooms.createTask(actor, roomId, {
        title: s.title,
        kind: s.kind || 'custom',
        prompt: s.prompt,
        assigneeId,
        dependsOn: s.dependsOn || [],
        wave: s.wave || 1,
        linkedJobId: s.linkedJobId || null,
        linkedTransferId: s.linkedTransferId || null,
        fleetDeviceId: s.fleetDeviceId || null,
      });
      this.#rooms.postMessage(actor, roomId, {
        fromId: coordinator.participant_id,
        toId: assigneeId,
        kind: 'assignment',
        taskId: task.task_id,
        body: `[업무 분배 / Wave ${task.wave}] ${task.title}`,
      });
      created.push(task);
    }
    return created;
  }

  /**
   * Builds rich contextual prompt combining the task prompt, shared ProjectMemory
   * records, peer inter-AI messages, latest artifact summaries, and any owner
   * intervention instructions.
   */
  #buildTaskPrompt(actor, roomId, task, participant) {
    const room = this.#rooms.getRoom(actor, roomId);
    const parts = [
      `[RIAN Commander Agent Room: ${room.name} (project=${room.project_id})]`,
      `Your role: ${participant.role} (${participant.display_name} / ${participant.provider})`,
      `Room goal: ${room.goal}`,
      `Task [${task.kind}, Wave ${task.wave}]: ${task.title}`,
      '',
      '--- Task Instructions ---',
      task.prompt,
    ];

    if (room.intervention_note) {
      parts.push('', '--- Owner Mid-Flight Intervention (HIGHEST PRIORITY) ---', room.intervention_note);
    }

    const peerMsgs = room.messages
      .filter(m => ['share_result', 'handoff', 'intervention', 'chat'].includes(m.kind))
      .slice(-8);
    if (peerMsgs.length) {
      parts.push('', '--- Shared Messages From Peer AIs / Owner ---');
      for (const m of peerMsgs) {
        parts.push(`- [#${m.seq} ${m.kind} from ${m.from_id}]: ${m.body.slice(0, 800)}`);
      }
    }

    if (room.artifacts.length) {
      parts.push('', '--- Latest Room Artifacts ---');
      const seen = new Set();
      for (const a of room.artifacts) {
        if (seen.has(a.artifact_key)) continue;
        seen.add(a.artifact_key);
        parts.push(`- ${a.artifact_key} v${a.version} (${a.title}): ${a.summary.slice(0, 500)}`);
      }
    }

    if (room.memory?.records?.length) {
      parts.push('', `--- Shared ProjectMemory (head rev ${room.memory.head}) ---`);
      for (const rec of room.memory.records.slice(-6)) {
        parts.push(`- [rev ${rec.revision} ${rec.item.kind}]: ${String(rec.item.text || '').slice(0, 400)}`);
      }
    }

    const handoffs = room.handoffs.filter(h => h.task_id === task.task_id);
    if (handoffs.length) {
      const latest = handoffs[0].packet;
      parts.push('', '--- Handoff Context From Previous AI ---', JSON.stringify({
        trigger: latest.trigger,
        from: latest.from,
        reason: latest.reason,
        pendingSteps: latest.pendingSteps,
        testSummary: latest.testSummary,
      }));
    }

    parts.push('', 'Keep your response concise, factual, grounded in real files/outputs, and free of any secrets.');
    return parts.join('\n');
  }

  /**
   * Executes a single task on its assigned AI adapter with live progress,
   * cancellation support, quota/auth classification, artifact publication,
   * inter-AI result sharing, and optional automatic handoff on quota/auth failure.
   */
  async runTask(actor, roomId, taskId, {cwd = null, timeoutMs = 180_000, autoHandoffToId = null, approvedRoot = null} = {}) {
    const room = this.#rooms.getRoom(actor, roomId);
    const task = room.tasks.find(t => t.task_id === taskId);
    if (!task) throw Error('TASK_NOT_FOUND');
    if (['COMPLETED', 'CANCELLED'].includes(task.state)) return task;

    const participant = room.participants.find(p => p.participant_id === task.assignee_id);
    if (!participant) throw Error('TASK_UNASSIGNED');
    if(participant.capabilities?.includes('continuity-v1'))throw Error('SESSION_LOCAL_BRIDGE_REQUIRED');
    const adapter = this.#getAdapter(participant.provider);

    if (!this.#activeControllers.has(roomId)) this.#activeControllers.set(roomId, new Map());
    const controller = new AbortController();
    this.#activeControllers.get(roomId).set(taskId, controller);

    const roomAbort = this.#roomAborts.get(roomId);
    const onRoomAbort = () => controller.abort();
    if (roomAbort) {
      if (roomAbort.signal.aborted) controller.abort();
      else roomAbort.signal.addEventListener('abort', onRoomAbort, {once: true});
    }

    this.#rooms.setParticipantHealth(actor, roomId, participant.participant_id, {
      inviteState: 'ACTIVE',
      healthCode: 'OK',
      healthMessage: `${task.title} 실행 중`,
    });
    this.#rooms.updateTaskProgress(actor, roomId, taskId, {
      state: 'RUNNING',
      progressPct: 10,
      progressStage: `RUNNING_${participant.provider.toUpperCase()}`,
    });

    const fullPrompt = this.#buildTaskPrompt(actor, roomId, task, participant);
    const workdir = cwd || room.workspace_path || process.cwd();

    let res;
    try {
      res = await adapter.execute({
        prompt: fullPrompt,
        cwd: workdir,
        model: participant.model || '',
        effort: participant.effort || '',
        sandbox: participant.sandbox || 'read-only',
        timeoutMs,
        signal: controller.signal,
        onProgress: ({pct, stage}) => {
          try {
            const latest = this.#rooms.getRoom(actor, roomId).tasks.find(t => t.task_id === taskId);
            if (latest && latest.state === 'RUNNING') {
              this.#rooms.updateTaskProgress(actor, roomId, taskId, {progressPct: pct, progressStage: stage});
            }
          } catch { /* ignore late progress after stop */ }
        },
      });
    } finally {
      if (roomAbort) roomAbort.signal.removeEventListener('abort', onRoomAbort);
      this.#activeControllers.get(roomId)?.delete(taskId);
    }

    // Re-check if owner cancelled/stopped mid-flight
    const currentTask = this.#rooms.getRoom(actor, roomId).tasks.find(t => t.task_id === taskId);
    if (currentTask?.state === 'CANCELLED' || controller.signal.aborted) {
      this.#rooms.setParticipantHealth(actor, roomId, participant.participant_id, {
        inviteState: 'JOINED',
        healthCode: 'OK',
        healthMessage: '작업 중단됨',
      });
      return this.#rooms.updateTaskProgress(actor, roomId, taskId, {
        state: 'CANCELLED',
        progressPct: currentTask?.progress_pct || 0,
        progressStage: 'CANCELLED_BY_OWNER',
        errorCode: 'CANCELLED',
        errorDetail: '사용자 개입으로 중단됨',
      });
    }

    if (!res.ok) {
      const code = res.error?.code || 'EXECUTION_FAILED';
      const detail = res.error?.summary || 'AI 실행 실패';
      const nextPState = (code === 'QUOTA_EXCEEDED' || code === 'RATE_LIMITED') ? 'QUOTA_LIMITED'
        : code === 'AUTH_ERROR' ? 'AUTH_ERROR'
        : 'ERROR';
      this.#rooms.setParticipantHealth(actor, roomId, participant.participant_id, {
        inviteState: nextPState,
        healthCode: code,
        healthMessage: detail,
      });
      const failed = this.#rooms.updateTaskProgress(actor, roomId, taskId, {
        state: 'FAILED',
        progressPct: 100,
        progressStage: `FAILED_${code}`,
        result: {provider: participant.provider, model: res.model, durationMs: res.durationMs, partialText: (res.text || '').slice(0, 1500)},
        errorCode: code,
        errorDetail: detail,
      });

      // Optional automatic handoff on quota/auth failure
      if (autoHandoffToId && res.error?.handoffSuggested && autoHandoffToId !== participant.participant_id) {
        const trigger = (code === 'QUOTA_EXCEEDED' || code === 'RATE_LIMITED') ? code : 'AUTH_ERROR';
        this.#rooms.handoffTask(actor, roomId, {
          taskId,
          toParticipantId: autoHandoffToId,
          trigger,
          reason: `${participant.display_name} ${code}: ${detail}`,
          pendingSteps: [task.title],
          approvedRoot,
        });
        return this.runTask(actor, roomId, taskId, {cwd, timeoutMs, autoHandoffToId: null, approvedRoot});
      }
      return failed;
    }

    // Success: publish versioned artifact, share result with coordinator & peers, sync ProjectMemory
    const artifactKey = `${task.kind}-${participant.provider}`.replace(/[^A-Za-z0-9._-]/g, '-').slice(0, 60);
    const artifact = this.#rooms.publishArtifact(actor, roomId, {
      artifactKey,
      title: `${task.title} (${participant.display_name})`,
      content: res.text,
      summary: res.text.slice(0, 350),
      mimeType: 'text/markdown',
      authorId: participant.participant_id,
      taskId,
    });

    this.#rooms.postMessage(actor, roomId, {
      fromId: participant.participant_id,
      toId: room.coordinator_id || null,
      kind: 'share_result',
      taskId,
      artifactId: artifact.artifact_id,
      artifactVersion: artifact.version,
      body: `[${task.kind} 완료 · ${artifactKey} v${artifact.version}]\n${res.text.slice(0, 3500)}`,
      recordMemory: true,
    });

    this.#rooms.setParticipantHealth(actor, roomId, participant.participant_id, {
      inviteState: 'JOINED',
      healthCode: 'OK',
      healthMessage: `완료 (${res.durationMs}ms)`,
    });

    return this.#rooms.updateTaskProgress(actor, roomId, taskId, {
      state: 'COMPLETED',
      progressPct: 100,
      progressStage: 'COMPLETED',
      result: {
        provider: participant.provider,
        model: res.model,
        durationMs: res.durationMs,
        artifact_key: artifact.artifact_key,
        artifact_version: artifact.version,
        artifact_sha256: artifact.sha256,
        summary: res.text.slice(0, 600),
        text: res.text,
        rawMeta: res.rawMeta || null,
      },
    });
  }

  /**
   * Executes all pending tasks wave-by-wave (parallel within each wave),
   * respecting dependencies, user pauses/stops, and automatically invoking the
   * Coordinator AI at the end to aggregate final results.
   */
  async runAllWaves(actor, roomId, {cwd = null, timeoutMs = 180_000, autoAggregate = true, fallbackParticipantId = null, approvedRoot = null} = {}) {
    const roomAbort = new AbortController();
    this.#roomAborts.set(roomId, roomAbort);
    this.#rooms.setRoomState(actor, roomId, 'RUNNING');

    try {
      while (true) {
        const room = this.#rooms.getRoom(actor, roomId);
        if (room.state === 'STOPPED' || roomAbort.signal.aborted) break;
        if (room.state === 'PAUSED') {
          return {room: this.#rooms.getRoom(actor, roomId), paused: true, aggregation: null};
        }

        const completedIds = new Set(room.tasks.filter(t => t.state === 'COMPLETED').map(t => t.task_id));
        const pending = room.tasks.filter(t => t.state === 'PENDING');
        if (!pending.length) break;

        const minWave = Math.min(...pending.map(t => t.wave));
        const runnable = pending.filter(t => t.wave === minWave && t.depends_on.every(dep => completedIds.has(dep)));
        if (!runnable.length) break;

        // Parallel execution of all runnable tasks in this wave!
        await Promise.allSettled(
          runnable.map(t => this.runTask(actor, roomId, t.task_id, {
            cwd,
            timeoutMs,
            autoHandoffToId: fallbackParticipantId,
            approvedRoot,
          }))
        );
      }

      const afterWaves = this.#rooms.getRoom(actor, roomId);
      if (afterWaves.state === 'STOPPED' || afterWaves.state === 'PAUSED') {
        return {room: afterWaves, paused: afterWaves.state === 'PAUSED', stopped: afterWaves.state === 'STOPPED', aggregation: null};
      }

      let aggregation = null;
      if (autoAggregate && afterWaves.tasks.some(t => t.state === 'COMPLETED')) {
        aggregation = await this.aggregateFinalResult(actor, roomId, {cwd, timeoutMs});
      }

      const finalRoom = this.#rooms.getRoom(actor, roomId);
      const anyFailed = finalRoom.tasks.some(t => t.state !== 'COMPLETED');
      if (finalRoom.state !== 'STOPPED' && finalRoom.state !== 'PAUSED') {
        this.#rooms.setRoomState(actor, roomId, anyFailed ? 'FAILED' : 'COMPLETED');
      }
      return {room: this.#rooms.getRoom(actor, roomId), aggregation};
    } finally {
      this.#roomAborts.delete(roomId);
    }
  }

  /**
   * Automatic final result aggregation by the designated Coordinator AI.
   */
  async aggregateFinalResult(actor, roomId, {cwd = null, timeoutMs = 180_000} = {}) {
    const room = this.#rooms.getRoom(actor, roomId, {includeArtifactContent: true});
    const coordinator = room.participants.find(p => p.participant_id === room.coordinator_id)
      || room.participants.find(p => p.role === 'coordinator')
      || room.participants[0];
    if (!coordinator) throw Error('COORDINATOR_NOT_FOUND');

    this.#rooms.setRoomState(actor, roomId, 'AGGREGATING');
    if(coordinator.capabilities?.includes('continuity-v1'))throw Error('SESSION_LOCAL_BRIDGE_REQUIRED');
    const adapter = this.#getAdapter(coordinator.provider);

    const taskSummaries = room.tasks.map(t => {
      const assignee = room.participants.find(p => p.participant_id === t.assignee_id);
      return [
        `### [${t.kind} / Wave ${t.wave}] ${t.title} — ${t.state}`,
        `Assignee: ${assignee ? `${assignee.display_name} (${assignee.provider})` : 'unassigned'}`,
        t.error_code ? `Error: ${t.error_code} (${t.error_detail})` : '',
        t.result?.text ? `Result:\n${t.result.text.slice(0, 3000)}` : '(no output)',
      ].filter(Boolean).join('\n');
    }).join('\n\n');

    const prompt = [
      `[RIAN Commander Agent Room — Final Aggregation]`,
      `You are the designated Coordinator AI (${coordinator.display_name} / ${coordinator.provider}).`,
      `Room: ${room.name} (project=${room.project_id})`,
      `Goal: ${room.goal}`,
      room.intervention_note ? `Owner Intervention: ${room.intervention_note}` : '',
      '',
      'Synthesize all completed participant results below into one clear, concise final report in Korean.',
      'Include: (1) 조사 요약, (2) 구현 결과, (3) 독립 검수 결과, (4) 미해결/주의 사항 및 최종 결론.',
      'Be strictly factual based only on the participant outputs below. Do not invent facts or expose secrets.',
      '',
      taskSummaries,
    ].filter(Boolean).join('\n');

    const res = await adapter.execute({
      prompt,
      cwd: cwd || room.workspace_path || process.cwd(),
      model: coordinator.model || '',
      effort: coordinator.effort || '',
      sandbox: 'read-only',
      timeoutMs,
    });

    if (!res.ok) {
      this.#rooms.setParticipantHealth(actor, roomId, coordinator.participant_id, {
        inviteState: (res.error?.code === 'QUOTA_EXCEEDED' || res.error?.code === 'RATE_LIMITED') ? 'QUOTA_LIMITED'
          : res.error?.code === 'AUTH_ERROR' ? 'AUTH_ERROR' : 'ERROR',
        healthCode: res.error?.code || 'AGGREGATION_FAILED',
        healthMessage: res.error?.summary || '최종 취합 실패',
      });
      throw Error(`AGGREGATION_FAILED:${res.error?.code || 'ERROR'}`);
    }

    const artifact = this.#rooms.publishArtifact(actor, roomId, {
      artifactKey: 'final-synthesis',
      title: `최종 통합 결과 (${coordinator.display_name})`,
      content: res.text,
      summary: res.text.slice(0, 400),
      mimeType: 'text/markdown',
      authorId: coordinator.participant_id,
    });

    this.#rooms.postMessage(actor, roomId, {
      fromId: coordinator.participant_id,
      kind: 'aggregation',
      artifactId: artifact.artifact_id,
      artifactVersion: artifact.version,
      body: res.text,
      recordMemory: true,
    });

    return {
      coordinator_id: coordinator.participant_id,
      provider: coordinator.provider,
      model: res.model,
      durationMs: res.durationMs,
      artifact,
    };
  }

  /**
   * User mid-flight intervention that immediately propagates abort signals to
   * live CLI child processes when stopping a room or cancelling a task.
   */
  interveneLive(actor, roomId, {action, note = '', taskId = null}) {
    const updated = this.#rooms.intervene(actor, roomId, {action, note, taskId});
    if (action === 'stop') {
      this.#roomAborts.get(roomId)?.abort();
      const map = this.#activeControllers.get(roomId);
      if (map) {
        for (const ctrl of map.values()) ctrl.abort();
      }
    } else if (action === 'cancel_task' && taskId) {
      this.#activeControllers.get(roomId)?.get(taskId)?.abort();
    }
    return updated;
  }
}
