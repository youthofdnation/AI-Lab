/**
 * RIAN Commander — Extensible AI Provider Registry.
 *
 * Replaces hardcoded provider arrays with a structured, honest registry covering:
 *  - assistant_session : Existing AI assistants & web conversations (official MCP / invite join)
 *  - subscription_cli  : Official local CLIs using existing user subscriptions
 *  - official_mcp      : Official MCP-compatible external clients
 *  - free_api          : Free-tier API integrations (opt-in)
 *  - paid_api          : Paid APIs (STRICTLY DISABLED BY DEFAULT)
 *  - local_llm         : Self-hosted / local LLM runtimes (Ollama, custom)
 *  - other_external    : Named external AIs without an official live adapter yet (honestly marked unsupported)
 *
 * Never marks unsupported providers as connected. Never stores keys/tokens.
 */

export const CONNECTION_MODES = Object.freeze([
  'assistant_session',
  'subscription_cli',
  'official_mcp',
  'free_api',
  'paid_api',
  'local_llm',
  'other_external',
]);

export const UI_CATEGORIES = Object.freeze([
  {id: 'all', label: '전체'},
  {id: 'assistant_session', label: 'AI 비서'},
  {id: 'free_api', label: '무료 API'},
  {id: 'paid_api', label: '유료 API'},
  {id: 'subscription_cli', label: '구독 CLI'},
  {id: 'local_llm', label: '로컬 AI'},
  {id: 'other_external', label: '기타'},
]);

export const RESPONSE_MODES = Object.freeze(['immediate', 'polling', 'manual_join', 'unsupported']);

const DEFAULT_PROVIDERS = [
  // 1. Existing AI assistants / web conversation sessions
  {
    id: 'chatgpt-web',
    name: 'ChatGPT',
    shortName: 'GPT',
    brandClass: 'gpt',
    category: 'assistant_session',
    connectionMode: 'assistant_session',
    responseMode: 'polling',
    requiresPc: false,
    apiCost: 'subscription',
    apiCostLabel: '기존 구독 (추가 API 비용 없음)',
    paidDefaultDisabled: false,
    supported: true,
    autonomousWakeup: false,
    supportsNativeResume: false,
    supportsCoordinator: true,
    defaultModels: ['gpt-5.4', 'gpt-5', 'o3'],
    aliases: ['chatgpt', 'chatgpt-web', 'astra', 'gpt'],
    limitation: '일반 웹 대화는 자동 호출(푸시 깨우기)을 지원하지 않으며, 공식 MCP 연결 또는 초대 참여 후 도구 호출로 응답합니다.',
  },
  {
    id: 'claude-web',
    name: 'Claude',
    shortName: 'C',
    brandClass: 'claude',
    category: 'assistant_session',
    connectionMode: 'assistant_session',
    responseMode: 'polling',
    requiresPc: false,
    apiCost: 'subscription',
    apiCostLabel: '기존 구독 (추가 API 비용 없음)',
    paidDefaultDisabled: false,
    supported: true,
    autonomousWakeup: false,
    supportsNativeResume: false,
    supportsCoordinator: true,
    defaultModels: ['claude-sonnet-4-6', 'claude-opus-4-6'],
    aliases: ['claude-web', 'claude_web'],
    limitation: '일반 웹 대화는 자동 깨우기를 지원하지 않으며, 공식 MCP 연결 또는 초대 참여 시 승인된 메시지만 공유합니다.',
  },
  {
    id: 'gemini-web',
    name: 'Gemini',
    shortName: 'G',
    brandClass: 'gemini',
    category: 'assistant_session',
    connectionMode: 'assistant_session',
    responseMode: 'manual_join',
    requiresPc: false,
    apiCost: 'subscription',
    apiCostLabel: '기존 구독 / 웹 대화',
    paidDefaultDisabled: false,
    supported: true,
    autonomousWakeup: false,
    supportsNativeResume: false,
    supportsCoordinator: true,
    defaultModels: ['gemini-2.5-pro', 'gemini-2.5-flash'],
    aliases: ['gemini-web', 'gemini_web'],
    limitation: '일반 Gemini 웹 대화는 자동 호출을 지원하지 않습니다. 즉시 실행은 Antigravity 구독 CLI 또는 공식 MCP 브리지를 사용하세요.',
  },

  // 2. Subscription-based local CLIs (immediate autonomous execution via outbound PC bridge)
  {
    id: 'claude-code',
    name: 'Claude Code',
    shortName: 'CC',
    brandClass: 'claude',
    category: 'subscription_cli',
    connectionMode: 'subscription_cli',
    responseMode: 'immediate',
    requiresPc: true,
    apiCost: 'subscription',
    apiCostLabel: '기존 Pro/Max 구독 (추가 API 비용 0원)',
    paidDefaultDisabled: false,
    supported: true,
    autonomousWakeup: true,
    supportsNativeResume: true,
    supportsCoordinator: true,
    defaultModels: ['claude-sonnet-4-6', 'claude-opus-4-6', 'claude-haiku-4-5'],
    aliases: ['claude', 'claude-code', 'claude_code'],
    limitation: '승인된 로컬 PC 브리지 연결 필요. 공식 세션 ID 기반 읽기 전용 재개 지원.',
  },
  {
    id: 'codex',
    name: 'Codex',
    shortName: 'CX',
    brandClass: 'gpt',
    category: 'subscription_cli',
    connectionMode: 'subscription_cli',
    responseMode: 'immediate',
    requiresPc: true,
    apiCost: 'subscription',
    apiCostLabel: '기존 ChatGPT 구독 (추가 API 비용 0원)',
    paidDefaultDisabled: false,
    supported: true,
    autonomousWakeup: true,
    supportsNativeResume: true,
    supportsCoordinator: true,
    defaultModels: ['gpt-5.4', 'gpt-5.3-codex', 'o4-mini'],
    aliases: ['codex', 'codex-cli'],
    limitation: '승인된 로컬 PC 브리지 연결 필요. 공식 세션 ID 기반 읽기 전용 재개 지원.',
  },
  {
    id: 'antigravity',
    name: 'Antigravity (Gemini)',
    shortName: 'AG',
    brandClass: 'gemini',
    category: 'subscription_cli',
    connectionMode: 'subscription_cli',
    responseMode: 'immediate',
    requiresPc: true,
    apiCost: 'subscription',
    apiCostLabel: '기존 구독 (추가 API 비용 0원)',
    paidDefaultDisabled: false,
    supported: true,
    autonomousWakeup: true,
    supportsNativeResume: false,
    supportsCoordinator: true,
    defaultModels: ['gemini-4-neon-medium', 'gemini-4-neon-high', 'gemini-pro-orchestrator-neon'],
    aliases: ['antigravity', 'antigravity-local', 'agy', 'gemini', 'gemini-cli'],
    limitation: '승인된 로컬 PC 브리지 연결 필요. 네이티브 세션 재개는 샌드박스 격리 검증 전까지 보류(단발 실행 지원).',
  },

  // 3. Official MCP external client
  {
    id: 'mcp-external',
    name: '공식 MCP 클라이언트',
    shortName: 'MCP',
    brandClass: 'other',
    category: 'other_external',
    connectionMode: 'official_mcp',
    responseMode: 'polling',
    requiresPc: false,
    apiCost: 'external_client',
    apiCostLabel: '외부 클라이언트 자체 계정',
    paidDefaultDisabled: false,
    supported: true,
    autonomousWakeup: false,
    supportsNativeResume: false,
    supportsCoordinator: true,
    defaultModels: [],
    aliases: ['mcp', 'mcp-external', 'official-mcp'],
    limitation: '공식 MCP 도구(rian_v2_room_join_invite / inbox / message)를 지원하는 외부 AI 클라이언트 전용.',
  },

  // 4. Free API (opt-in)
  {
    id: 'gemini-free-api',
    name: 'Gemini 무료 API',
    shortName: 'G-F',
    brandClass: 'gemini',
    category: 'free_api',
    connectionMode: 'free_api',
    responseMode: 'polling',
    requiresPc: false,
    apiCost: 'free',
    apiCostLabel: '무료 티어 (한도 초과 시 자동 차단)',
    paidDefaultDisabled: false,
    supported: false,
    autonomousWakeup: false,
    supportsNativeResume: false,
    supportsCoordinator: false,
    defaultModels: ['gemini-2.5-flash'],
    aliases: ['gemini-free', 'gemini-free-api'],
    limitation: '무료 API 키 별도 보안 등록 전까지 미연결 상태. 채팅·초대 문구에 API 키 입력 금지.',
  },

  // 5. Paid APIs (DISABLED BY DEFAULT)
  {
    id: 'openai-api',
    name: 'OpenAI API',
    shortName: 'OA',
    brandClass: 'gpt',
    category: 'paid_api',
    connectionMode: 'paid_api',
    responseMode: 'unsupported',
    requiresPc: false,
    apiCost: 'paid_disabled',
    apiCostLabel: '유료 API (기본 비활성화)',
    paidDefaultDisabled: true,
    supported: false,
    autonomousWakeup: false,
    supportsNativeResume: false,
    supportsCoordinator: false,
    defaultModels: ['gpt-5', 'gpt-5-mini'],
    aliases: ['openai-api'],
    limitation: '유료 API는 기본 비활성화되어 있습니다. 소유자 별도 승인 없이는 호출되지 않습니다.',
  },
  {
    id: 'anthropic-api',
    name: 'Anthropic API',
    shortName: 'AN',
    brandClass: 'claude',
    category: 'paid_api',
    connectionMode: 'paid_api',
    responseMode: 'unsupported',
    requiresPc: false,
    apiCost: 'paid_disabled',
    apiCostLabel: '유료 API (기본 비활성화)',
    paidDefaultDisabled: true,
    supported: false,
    autonomousWakeup: false,
    supportsNativeResume: false,
    supportsCoordinator: false,
    defaultModels: ['claude-sonnet-4-6'],
    aliases: ['anthropic-api'],
    limitation: '유료 API는 기본 비활성화되어 있습니다. 소유자 별도 승인 없이는 호출되지 않습니다.',
  },

  // 6. Local / self-hosted LLM
  {
    id: 'ollama-local',
    name: 'Ollama 로컬 AI',
    shortName: 'OL',
    brandClass: 'local',
    category: 'local_llm',
    connectionMode: 'local_llm',
    responseMode: 'immediate',
    requiresPc: true,
    apiCost: 'local_free',
    apiCostLabel: '로컬 실행 (API 비용 0원)',
    paidDefaultDisabled: false,
    supported: true,
    autonomousWakeup: true,
    supportsNativeResume: false,
    supportsCoordinator: false,
    defaultModels: ['gemma3:4b-it-qat', 'qwen2.5-coder:7b'],
    aliases: ['ollama', 'ollama-local', 'local-llm'],
    limitation: '승인된 로컬 PC의 Ollama 런타임 실행 필요. GPU 실행 정책 및 자원 한도를 준수합니다.',
  },
  {
    id: 'custom-local',
    name: '자체 AI / 로컬 LLM',
    shortName: 'LOC',
    brandClass: 'local',
    category: 'local_llm',
    connectionMode: 'local_llm',
    responseMode: 'polling',
    requiresPc: true,
    apiCost: 'local_free',
    apiCostLabel: '자체 호스팅 (API 비용 0원)',
    paidDefaultDisabled: false,
    supported: false,
    autonomousWakeup: false,
    supportsNativeResume: false,
    supportsCoordinator: false,
    defaultModels: [],
    aliases: ['custom-local', 'self-hosted', 'youngmin-local'],
    limitation: '별도 승인된 자체 엔드포인트 등록 전까지 미연결 상태로 표시됩니다.',
  },

  // 7. Other named external AIs (honest status: NOT claimed connected without official interface)
  ...['dots:Dots:DT', 'pickle:Pickle:PK', 'instinct:Instinct:IN', 'vooy:Vooy:VY', 'duet:Duet:DU', 'muse:Muse:MU'].map(spec => {
    const [id, name, shortName] = spec.split(':');
    return {
      id,
      name,
      shortName,
      brandClass: 'other',
      category: 'other_external',
      connectionMode: 'other_external',
      responseMode: 'unsupported',
      requiresPc: false,
      apiCost: 'external_client',
      apiCostLabel: '외부 서비스 (공식 연동 미지원)',
      paidDefaultDisabled: false,
      supported: false,
      autonomousWakeup: false,
      supportsNativeResume: false,
      supportsCoordinator: false,
      defaultModels: [],
      aliases: [id],
      limitation: `${name}의 공식 MCP/API 자동 연동 인터페이스가 아직 연결되지 않아 연결 완료로 표시하지 않습니다. 공식 인터페이스 지원 시 레지스트리 확장으로 즉시 추가할 수 있습니다.`,
    };
  }),
  {
    id: 'other-external',
    name: '기타 외부 AI',
    shortName: 'EXT',
    brandClass: 'other',
    category: 'other_external',
    connectionMode: 'other_external',
    responseMode: 'manual_join',
    requiresPc: false,
    apiCost: 'external_client',
    apiCostLabel: '외부 AI (공식 MCP/초대 필요)',
    paidDefaultDisabled: false,
    supported: false,
    autonomousWakeup: false,
    supportsNativeResume: false,
    supportsCoordinator: false,
    defaultModels: [],
    aliases: ['other', 'other-external', 'external'],
    limitation: '공식 MCP 또는 승인된 어댑터가 등록되기 전까지는 수동 기록 전용이며 자동 연결로 표시하지 않습니다.',
  },
];

export class ProviderRegistry {
  #byId = new Map();
  #aliases = new Map();

  constructor(initial = DEFAULT_PROVIDERS) {
    for (const item of initial) this.register(item);
  }

  register(spec) {
    if (!spec || typeof spec.id !== 'string' || !/^[a-z0-9][a-z0-9._-]{0,47}$/.test(spec.id)) {
      throw Error('INVALID_PROVIDER_SPEC');
    }
    const normalized = Object.freeze({
      id: spec.id,
      name: String(spec.name || spec.id),
      shortName: String(spec.shortName || spec.id.slice(0, 3).toUpperCase()),
      brandClass: String(spec.brandClass || 'other'),
      category: String(spec.category || 'other_external'),
      connectionMode: CONNECTION_MODES.includes(spec.connectionMode) ? spec.connectionMode : 'other_external',
      responseMode: RESPONSE_MODES.includes(spec.responseMode) ? spec.responseMode : 'unsupported',
      requiresPc: Boolean(spec.requiresPc),
      apiCost: String(spec.apiCost || 'external_client'),
      apiCostLabel: String(spec.apiCostLabel || ''),
      paidDefaultDisabled: Boolean(spec.paidDefaultDisabled),
      supported: Boolean(spec.supported),
      autonomousWakeup: Boolean(spec.autonomousWakeup),
      supportsNativeResume: Boolean(spec.supportsNativeResume),
      supportsCoordinator: Boolean(spec.supportsCoordinator),
      defaultModels: Object.freeze([...(spec.defaultModels || [])]),
      aliases: Object.freeze([...new Set([spec.id, ...(spec.aliases || [])].map(a => String(a).trim().toLowerCase()))]),
      limitation: String(spec.limitation || ''),
    });
    this.#byId.set(normalized.id, normalized);
    for (const alias of normalized.aliases) this.#aliases.set(alias, normalized.id);
    return normalized;
  }

  normalize(input) {
    if (typeof input !== 'string') return '';
    const key = input.trim().toLowerCase();
    return this.#aliases.get(key) || key;
  }

  has(input) {
    return this.#byId.has(this.normalize(input));
  }

  get(input) {
    return this.#byId.get(this.normalize(input)) || null;
  }

  ids() {
    return [...this.#byId.keys()];
  }

  list({category = 'all', search = ''} = {}) {
    const q = String(search || '').trim().toLowerCase();
    return [...this.#byId.values()].filter(p => {
      if (category && category !== 'all' && p.category !== category) return false;
      if (q && !`${p.id} ${p.name} ${p.limitation} ${p.apiCostLabel}`.toLowerCase().includes(q)) return false;
      return true;
    });
  }

  isLocalImmediate(input) {
    const p = this.get(input);
    return Boolean(p && p.requiresPc && p.responseMode === 'immediate' && p.supported);
  }

  isPaidDisabled(input, {paidApiEnabled = false} = {}) {
    const p = this.get(input);
    return Boolean(p && p.paidDefaultDisabled && !paidApiEnabled);
  }

  describeCatalog({probeMap = {}, bridges = [], paidApiEnabled = false} = {}) {
    const onlineBridges = (bridges || []).filter(b => b.online);
    return [...this.#byId.values()].map(spec => {
      const localProbe = probeMap[spec.id] || null;
      const bridgeMatch = onlineBridges.find(b => b.providers?.[spec.id]?.authOk === true) || null;
      const bridgeInfo = bridgeMatch?.providers?.[spec.id] || null;
      const paidBlocked = spec.paidDefaultDisabled && !paidApiEnabled;

      let liveStatus = 'UNSUPPORTED';
      let liveStatusLabel = '미지원';
      let connected = false;
      if (paidBlocked) {
        liveStatus = 'PAID_DISABLED';
        liveStatusLabel = '유료 API 비활성화';
      } else if (!spec.supported) {
        liveStatus = 'UNSUPPORTED';
        liveStatusLabel = '미지원 · 공식 연동 없음';
      } else if (spec.requiresPc) {
        if (bridgeInfo?.authOk) {
          liveStatus = 'CONNECTED';
          liveStatusLabel = `연결됨 (${bridgeMatch.hostname})`;
          connected = true;
        } else if (localProbe?.authOk) {
          liveStatus = 'LOCAL_READY';
          liveStatusLabel = '로컬 인증됨 (브리지 대기)';
        } else if (localProbe?.healthCode === 'AUTH_ERROR') {
          liveStatus = 'AUTH_ERROR';
          liveStatusLabel = '인증 필요';
        } else {
          liveStatus = 'DISCONNECTED';
          liveStatusLabel = 'PC 브리지 미연결';
        }
      } else if (spec.connectionMode === 'assistant_session' || spec.connectionMode === 'official_mcp') {
        liveStatus = 'INVITE_READY';
        liveStatusLabel = '초대 · 공식 MCP 참여 가능';
      }

      return {
        ...spec,
        connected,
        paidBlocked,
        liveStatus,
        liveStatusLabel,
        viaBridge: bridgeMatch?.hostname || null,
        version: bridgeInfo?.version || localProbe?.version || null,
        availableModels: bridgeInfo?.availableModels || localProbe?.availableModels || spec.defaultModels,
        continuityBindings: bridgeInfo?.continuity_bindings || [],
      };
    });
  }
}

export const DEFAULT_PROVIDER_REGISTRY = new ProviderRegistry();
export const ROOM_PROVIDERS = DEFAULT_PROVIDER_REGISTRY.ids();
export const LOCAL_CLI_PROVIDERS = ['claude-code', 'codex', 'antigravity'];
export const EXTERNAL_WEB_PROVIDERS = ['chatgpt-web', 'claude-web', 'gemini-web', 'mcp-external'];
export const normalizeProvider = p => DEFAULT_PROVIDER_REGISTRY.normalize(p);
