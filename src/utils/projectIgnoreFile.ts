import * as fs from 'fs';
import * as path from 'path';
import { ConfigError } from '../core/errors/scanErrors';
import { readFileSafe } from './filesystem/safeFs';

export function loadIgnoreList(root: string): string[] {
  const ignorePath = path.resolve(root, '.securetrailignore');
  try {
    if (!fs.lstatSync(ignorePath, { throwIfNoEntry: false })) return [];
  } catch {
    throw new ConfigError('Unable to inspect project ignore file.', ignorePath);
  }
  const result = readFileSafe(ignorePath, root);
  if (!result.ok || result.content === undefined) {
    throw new ConfigError(`Unable to read project ignore file (${result.diagnostic?.code ?? 'READ_ERROR'}).`, ignorePath);
  }
  return result.content.split(/\r\n|\r|\n/)
    .map(line => line.trim())
    .filter(line => line && !line.startsWith('#'));
}
