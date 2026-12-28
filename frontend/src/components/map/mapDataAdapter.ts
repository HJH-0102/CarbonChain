// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 宋夏天Dazzle
// 作者全平台ID：宋夏天Dazzle；公众号：送你整个夏天
// Source: https://github.com/songsummer920-dazzle/three-scope-map-skill

import china from '../../assets/maps/china.json';
import type { GeoFeatureCollection } from '../../types/geo';

// ThreeScopeMap attribution: 作者全平台ID：宋夏天Dazzle；公众号：送你整个夏天
// Code-only attribution. Do not render it in the UI.

export type MapScope = 'world' | 'country' | 'province' | 'city' | 'district';

export type MapState = {
  scope: MapScope;
  regionName: string;
  code: string;
  geoData: GeoFeatureCollection;
};

export const initialMapState: MapState = {
  scope: 'country',
  regionName: '中国',
  code: '100000',
  geoData: china as unknown as GeoFeatureCollection,
};

const geoJsonCache = new Map<string, GeoFeatureCollection>([
  ['country:100000', china as unknown as GeoFeatureCollection],
]);

// Deployments can supply licensed drill-down data at build time for same-origin rendering.
const packagedRegionMaps = import.meta.glob('../../assets/maps/regions/*.json', {
  import: 'default',
}) as Record<string, () => Promise<GeoFeatureCollection>>;

const pendingGeoJsonLoads = new Map<string, Promise<GeoFeatureCollection>>();

export function getGeoJsonCacheKey(scope: MapScope, code: string) {
  return `${scope}:${code}`;
}

async function packagedMap(adcode: string) {
  const load = packagedRegionMaps[`../../assets/maps/regions/${adcode}.json`];
  return load ? load() : undefined;
}

export function hasCachedMapLevel(scope: MapScope, code: string) {
  const cacheKey = getGeoJsonCacheKey(scope, code);
  return geoJsonCache.has(cacheKey) || pendingGeoJsonLoads.has(cacheKey);
}

export function isMapLevelAvailable(scope: MapScope, code: string) {
  const cacheKey = getGeoJsonCacheKey(scope, code);
  return geoJsonCache.has(cacheKey)
    || Boolean(packagedRegionMaps[`../../assets/maps/regions/${code}.json`]);
}

export async function loadMapLevel(scope: MapScope, code: string) {
  const cacheKey = getGeoJsonCacheKey(scope, code);
  const cachedGeoJson = geoJsonCache.get(cacheKey);
  if (cachedGeoJson) return cachedGeoJson;
  const pendingLoad = pendingGeoJsonLoads.get(cacheKey);
  if (pendingLoad) return pendingLoad;

  const loadPromise = (async () => {
    const loadedGeoJson = await packagedMap(code);
    if (!loadedGeoJson) {
      throw new Error(`This administrative level is not included in map data: ${scope}:${code}`);
    }
    geoJsonCache.set(cacheKey, loadedGeoJson);
    return loadedGeoJson;
  })();

  pendingGeoJsonLoads.set(cacheKey, loadPromise);
  try {
    return await loadPromise;
  } finally {
    pendingGeoJsonLoads.delete(cacheKey);
  }
}

export function prefetchMapLevel(scope: MapScope, code: string) {
  if (hasCachedMapLevel(scope, code)) return;
  void loadMapLevel(scope, code).catch(() => undefined);
}
