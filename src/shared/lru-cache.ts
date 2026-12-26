export interface PactiumWeightedLruCache<Key = unknown, Value = unknown> {
  readonly size: number;
  readonly weight: number;
  has(key: Key): boolean;
  get(key: Key): Value | undefined;
  set(key: Key, value: Value, explicitWeight?: number): Value;
  delete(key: Key): boolean;
  clear(): void;
  keys(): IterableIterator<Key>;
}

export function cacheGet<Key, Value>(cache: Map<Key, Value>, key: Key): Value | undefined {
  if (!cache.has(key)) return undefined;
  const value = cache.get(key)!;
  cache.delete(key);
  cache.set(key, value);
  return value;
}

export function cacheSet<Key, Value>(cache: Map<Key, Value>, key: Key, value: Value, limit: number): void {
  if (cache.has(key)) cache.delete(key);
  cache.set(key, value);
  while (cache.size > limit) {
    const oldest = cache.keys().next().value;
    if (oldest !== undefined) cache.delete(oldest);
    else break;
  }
}

export function createWeightedLruCache<Key = unknown, Value = unknown>(options: {
  readonly maxEntries?: number;
  readonly maxWeight?: number;
  readonly weightOf?: (value: Value, key: Key) => number;
} = {}): PactiumWeightedLruCache<Key, Value> {
  const configuredEntries = Number(options.maxEntries ?? 256);
  const configuredWeight = Number(options.maxWeight ?? Number.MAX_SAFE_INTEGER);
  const weightOf = options.weightOf ?? (() => 1);
  const entryLimit =
    Number.isSafeInteger(configuredEntries) && configuredEntries > 0 ? configuredEntries : 256;
  const weightLimit =
    Number.isFinite(configuredWeight) && configuredWeight > 0
      ? configuredWeight
      : Number.MAX_SAFE_INTEGER;
  const entries = new Map<Key, Value>();
  const weights = new Map<Key, number>();
  let totalWeight = 0;

  function remove(key: Key): boolean {
    if (!entries.has(key)) return false;
    entries.delete(key);
    totalWeight -= Number(weights.get(key) || 0);
    weights.delete(key);
    return true;
  }

  return Object.freeze({
    get size(): number {
      return entries.size;
    },
    get weight(): number {
      return totalWeight;
    },
    has(key: Key): boolean {
      return entries.has(key);
    },
    get(key: Key): Value | undefined {
      return cacheGet(entries, key);
    },
    set(key: Key, value: Value, explicitWeight?: number): Value {
      const measured = explicitWeight === undefined ? weightOf(value, key) : explicitWeight;
      const numericWeight = Number(measured);
      const weight = Number.isFinite(numericWeight) && numericWeight > 0 ? numericWeight : 0;
      remove(key);
      if (weight > weightLimit) return value;
      entries.set(key, value);
      weights.set(key, weight);
      totalWeight += weight;
      while (entries.size > entryLimit || totalWeight > weightLimit) {
        const oldest = entries.keys().next().value;
        if (oldest !== undefined) remove(oldest);
        else break;
      }
      return value;
    },
    delete: remove,
    clear(): void {
      entries.clear();
      weights.clear();
      totalWeight = 0;
    },
    keys(): IterableIterator<Key> {
      return entries.keys();
    }
  });
}
