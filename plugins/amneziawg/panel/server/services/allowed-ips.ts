import { complementCidrs, mergeRanges, parseCidr4, type Range } from '../../../utils/cidr.js';
import { readDirectRouting, getCountryNetworks } from '../../vpn/services/direct-routing-store.js';

let allowedIpsCache: { key: string; value: string[] } | null = null;

export function invalidateAllowedIpsCache(): void {
  allowedIpsCache = null;
}

const FULL_IPV6 = '::/0';

/**
 * `AllowedIPs` клиентского конфига AmneziaWG. Без включённой функции (или без единой загруженной сети) — прежнее
 * `0.0.0.0/0, ::/0`. IPv6 всегда идёт через туннель (защита от утечки, docs/subscriptions.md).
 */
export function awgAllowedIps(settings = readDirectRouting()): string[] {
  if (!settings.enabled || !settings.awg) return ['0.0.0.0/0', FULL_IPV6];
  const sources = settings.countries.map((c) => getCountryNetworks(c)).filter((n): n is string[] => n !== null);
  const own = settings.cidrs.filter((c) => !c.includes(':'));
  const key = JSON.stringify([settings.countries, own, sources.map((s) => s.length)]);
  if (allowedIpsCache?.key === key) return allowedIpsCache.value;

  const ranges: Range[] = [...sources.flat(), ...own].map(parseCidr4).filter((r): r is Range => r !== null);
  const value = ranges.length ? [...complementCidrs(mergeRanges(ranges)), FULL_IPV6] : ['0.0.0.0/0', FULL_IPV6];
  allowedIpsCache = { key, value };
  return value;
}
