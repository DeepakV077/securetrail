import { PathResolutionCache, readFileSafe, SafeReadResult } from '../../utils/filesystem/safeFs';
import { fileIdentity } from './fileCoverage';

export type SourceSnapshot = Readonly<SafeReadResult & { identity: string }>;
export type AcquireSource = (
  file: string,
  root: string,
  maxBytes: number,
  signal?: AbortSignal,
  deadlineAt?: number
) => Promise<SourceSnapshot | undefined>;

interface Consumer {
  active: () => boolean;
  resolve: (result: SourceSnapshot | undefined) => void;
  reject: (error: unknown) => void;
}

interface PendingRead {
  handle: NodeJS.Immediate;
  consumers: Consumer[];
}

const MAX_PENDING = 4;
const MAX_SHARED_FILE_BYTES = 1024 * 1024;

/** Coalesce overlapping reads only. Completed snapshots are owned by their consumers. */
export function createSourceAcquisition(pathCache: PathResolutionCache): {
  acquire: AcquireSource;
  close: () => void;
} {
  const pending = new Map<string, PendingRead>();
  let closed = false;
  const acquire: AcquireSource = (file, root, maxBytes, signal, deadlineAt) => {
    const active = (): boolean => !closed && !signal?.aborted &&
      (deadlineAt === undefined || Date.now() < deadlineAt);
    if (!active()) return Promise.resolve(undefined);

    const key = JSON.stringify([root, file, maxBytes]);
    const job = pending.get(key);
    const readSnapshot = (readerActive: () => boolean): SourceSnapshot => {
      const result = readFileSafe(file, root, maxBytes, pathCache, { active: readerActive });
      if (result.diagnostic) Object.freeze(result.diagnostic);
      return Object.freeze({ ...result, identity: fileIdentity(root, file) });
    };
    if (maxBytes > MAX_SHARED_FILE_BYTES || (job ? job.consumers.length >= 2 : pending.size >= MAX_PENDING)) {
      const result = readSnapshot(active);
      return Promise.resolve(active() ? result : undefined);
    }

    return new Promise((resolve, reject) => {
      const consumer = { active, resolve, reject };
      if (job) {
        job.consumers.push(consumer);
        return;
      }
      const consumers = [consumer];
      const anyActive = (): boolean => consumers.some(waiter => waiter.active());
      const handle = setImmediate(() => {
        pending.delete(key);
        try {
          const result = anyActive() ? readSnapshot(anyActive) : undefined;
          for (const waiter of consumers) waiter.resolve(waiter.active() ? result : undefined);
        } catch (error) {
          for (const waiter of consumers) waiter.reject(error);
        }
      });
      pending.set(key, { handle, consumers });
    });
  };

  return {
    acquire,
    close() {
      closed = true;
      for (const job of pending.values()) {
        clearImmediate(job.handle);
        for (const consumer of job.consumers) consumer.resolve(undefined);
      }
      pending.clear();
    },
  };
}
