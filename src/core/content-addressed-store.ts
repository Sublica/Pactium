import { PACTIUM_PROTOCOL } from "../protocol/constants.js";
import type { PactiumRecord, PactiumStoragePort } from "../protocol/types.js";
import { asArray } from "../shared/records.js";

export function createContentAddressedStore(options: {
  readonly storage: PactiumStoragePort;
  readonly defaultKind?: string;
  readonly defaultCodec?: string;
  readonly pinScope?: string;
}) {
  const storage = options.storage;
  const defaultKind = options.defaultKind ?? "canonical";
  const defaultCodec = options.defaultCodec ?? "pactium-jcs";
  const pinScope = options.pinScope ?? "cas-pins";

  return {
    protocol: PACTIUM_PROTOCOL,
    async put(value: unknown, opts: PactiumRecord = {}) {
      return storage.putBlock(value, {
        kind: opts["kind"] ?? defaultKind,
        codec: opts["codec"] ?? defaultCodec,
        refs: asArray(opts["refs"])
      });
    },
    async get(cid: string) {
      return storage.getBlock(cid);
    },
    async has(cid: string) {
      return storage.hasBlock(cid);
    },
    async walk(rootCid: string) {
      return storage.walk(rootCid);
    },
    async pin(name: string, cid: string) {
      await storage.putProtocolObject(pinScope, name, { cid });
      return { name, cid };
    },
    async unpin(name: string) {
      if (storage.deleteProtocolObject) {
        await storage.deleteProtocolObject(pinScope, name);
      }
    },
    async listPins() {
      if (!storage.listProtocolObjectKeys) return [];
      return storage.listProtocolObjectKeys(pinScope);
    }
  };
}
