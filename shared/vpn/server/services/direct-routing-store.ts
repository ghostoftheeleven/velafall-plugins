import { getSetting } from '../../../db/index.js';

export interface DirectRoutingSettings {
  enabled: boolean;
  /** Коды стран ISO 3166-1 alpha-2 в нижнем регистре */
  countries: string[];
  /** Домены (суффиксы): `ru`, `example.com` */
  domains: string[];
  /** Свои сети IPv4/IPv6 */
  cidrs: string[];
  /** Исключать сети стран и свои IPv4 из AllowedIPs конфигов AmneziaWG */
  awg: boolean;
}

export const COUNTRY_CODE = /^[a-z]{2}$/;
export const geoKey = (country: string) => `geo_v4_${country}`;

function parseStored(key: string): string[] {
  try {
    const parsed = JSON.parse(getSetting(key) ?? '[]');
    return Array.isArray(parsed) ? parsed.filter((v) => typeof v === 'string') : [];
  } catch {
    return [];
  }
}

export function readDirectRouting(): DirectRoutingSettings {
  return {
    enabled: getSetting('direct_enabled') === '1',
    countries: parseStored('direct_countries').filter((c) => COUNTRY_CODE.test(c)),
    domains: parseStored('direct_domains'),
    cidrs: parseStored('direct_cidrs'),
    awg: getSetting('direct_awg') === '1',
  };
}

export function getCountryNetworks(country: string): string[] | null {
  const raw = getSetting(geoKey(country));
  return raw ? raw.split('\n') : null;
}
