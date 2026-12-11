import { isProxy } from 'node:util/types';

export const plain = value => value !== null && typeof value === 'object' && !isProxy(value) &&
  [Object.prototype, null].includes(Object.getPrototypeOf(value));

export function canonicalJson(value) {
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  if (plain(value)) return '{' + Object.keys(value).sort()
    .map(key => JSON.stringify(key) + ':' + canonicalJson(value[key])).join(',') + '}';
  return JSON.stringify(value);
}

// Snapshot JSON data without invoking accessors or collapsing non-JSON values.
export function jsonSnapshot(value, { freeze = false } = {}) {
  const ancestors = new Set();
  function copy(item) {
    if (item === null || typeof item === 'string' || typeof item === 'boolean') return item;
    if (Number.isFinite(item)) return Object.is(item, -0) ? 0 : item;
    if ((!plain(item) && (!Array.isArray(item) || isProxy(item))) || ancestors.has(item)) {
      throw new TypeError('Expected JSON data');
    }
    ancestors.add(item);
    const descriptors = Object.getOwnPropertyDescriptors(item);
    const array = Array.isArray(item);
    if (array) delete descriptors.length;
    const keys = Reflect.ownKeys(descriptors);
    const entries = keys.map((key, index) => {
      const descriptor = descriptors[key];
      if (typeof key !== 'string' || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value') ||
          array && key !== String(index)) throw new TypeError('Expected JSON data properties');
      return [key, copy(descriptor.value)];
    });
    if (array && keys.length !== item.length) throw new TypeError('Expected a dense JSON array');
    ancestors.delete(item);
    const result = array ? entries.map(([, entry]) => entry) : Object.fromEntries(entries);
    return freeze ? Object.freeze(result) : result;
  }
  return copy(value);
}
