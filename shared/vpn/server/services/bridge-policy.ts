import type { BridgeStateRow } from '../../../db/types.js';
import type { ProbeResult } from '../../../services/probe.service.js';

/** Условия переключения в режиме auto (docs/bridges.md). */
export const FAIL_STREAK_TO_ACTIVATE = 2;
export const OK_STREAK_TO_RELEASE = 3;
export const BRIDGE_HOLD_MS = 12 * 60 * 60 * 1000;

const MINUTE = 60_000;
const PASSIVE_MIN_CLIENTS = 3;
const PASSIVE_SILENCE_MS = 15 * MINUTE;
const PASSIVE_LOOKBACK_MS = 6 * 60 * MINUTE;
const PASSIVE_CLUSTER_MS = 10 * MINUTE;
const PASSIVE_ALIVE_MS = 5 * MINUTE;

export interface Handshake {
  country: string | null;
  last_handshake: string;
}

/** Массовый обрыв в одной стране при живой ноде. Клиент без страны тоже подтверждает живость. */
export function clientsDisconnected(rows: readonly Handshake[], country: string, now: number): boolean {
  const own: number[] = [];
  let latest = -Infinity;
  let othersAlive = false;
  for (const row of rows) {
    const time = Date.parse(row.last_handshake);
    if (!Number.isFinite(time)) continue;
    if (row.country !== country) {
      if (now - time <= PASSIVE_ALIVE_MS) othersAlive = true;
    } else if (now - time <= PASSIVE_LOOKBACK_MS) {
      own.push(time);
      latest = Math.max(latest, time);
    }
  }
  if (!othersAlive || own.length < PASSIVE_MIN_CLIENTS || now - latest < PASSIVE_SILENCE_MS) return false;

  // Оба окна отсчитываются от последнего рукопожатия в стране, а не от времени проверки.
  let cluster = 0;
  let activeHour = 0;
  for (const time of own) {
    if (latest - time <= PASSIVE_CLUSTER_MS) cluster++;
    if (latest - time <= 60 * MINUTE) activeHour++;
  }
  return cluster >= PASSIVE_MIN_CLIENTS && cluster >= 0.6 * activeHour;
}

type State = Omit<BridgeStateRow, 'server_id' | 'country'>;
interface Signals {
  now: number;
  fromProbe: boolean;
  countryProbed: boolean;
  passive: boolean;
  probe?: Pick<ProbeResult, 'method' | 'verified' | 'total_nodes' | 'ok_nodes'>;
}

/** Только новый подтверждённый замер меняет серии. Фоновый пересчёт учитывает последнее измерение и срок удержания. */
export function nextBridgeState(previous: State | undefined, { now, fromProbe, countryProbed, passive, probe }: Signals): State {
  const state: State = previous ? { ...previous } : { active: 0, fail_streak: 0, ok_streak: 0, reason: null, changed_at: null };
  // Неподтверждённая журналом заглушка ничего не доказывает (инвариант 37).
  const verified = probe && (probe.method !== 'stub' || probe.verified);
  const problem = verified && probe.total_nodes > 0 && probe.ok_nodes * 2 < probe.total_nodes;
  if (fromProbe && verified) {
    state.fail_streak = problem ? state.fail_streak + 1 : 0;
    state.ok_streak = problem ? 0 : state.ok_streak + 1;
  }

  if (!state.active) {
    if (!passive && state.fail_streak < FAIL_STREAK_TO_ACTIVATE) return state;
    state.active = 1;
    state.reason = passive ? 'clients' : 'probe';
  } else {
    const held = !state.changed_at || now - Date.parse(state.changed_at) >= BRIDGE_HOLD_MS;
    if (passive || problem || !held || (countryProbed && state.ok_streak < OK_STREAK_TO_RELEASE)) return state;
    state.active = 0;
    state.reason = null;
  }
  state.changed_at = new Date(now).toISOString();
  return state;
}
