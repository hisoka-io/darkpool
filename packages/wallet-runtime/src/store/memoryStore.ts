import type { RuntimeStore } from "./runtimeStore.js";

/** A `RuntimeStore` that lasts as long as the object does. */
export class MemoryStore implements RuntimeStore {
  readonly rows = new Map<string, string>();

  get(key: string): Promise<string | null> {
    return Promise.resolve(this.rows.get(key) ?? null);
  }

  set(key: string, value: string): Promise<void> {
    return this.setMany([[key, value]]);
  }

  setMany(
    entries: readonly (readonly [string, string | null])[],
  ): Promise<void> {
    for (const [key, value] of entries)
      if (value === null) this.rows.delete(key);
      else this.rows.set(key, value);
    return Promise.resolve();
  }
}
