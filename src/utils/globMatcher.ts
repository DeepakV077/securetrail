interface GlobOptions {
  unanchored?: boolean;
  descendants?: boolean;
  question?: boolean;
  optionalDirectory?: boolean;
  allowEmptyDirectory?: boolean;
}

/** Match path globs with bounded state transitions instead of regexp backtracking. */
export function compilePathGlob(pattern: string, options: GlobOptions = {}): (value: string) => boolean {
  if (!pattern.includes('*') && (!options.question || !pattern.includes('?'))) {
    const matches = (value: string, start: number): boolean =>
      value.startsWith(pattern, start) &&
      (value.length === start + pattern.length ||
        (Boolean(options.descendants) && value[start + pattern.length] === '/'));
    return value => {
      if (matches(value, 0)) return true;
      if (!options.unanchored) return false;
      for (let start = value.indexOf('/'); start >= 0; start = value.indexOf('/', start + 1)) {
        if (matches(value, start + 1)) return true;
      }
      return false;
    };
  }

  const tokens: string[] = [];
  let minimumLength = 0;
  for (let index = 0; index < pattern.length; index++) {
    const char = pattern[index];
    if (char === '*' && pattern[index + 1] === '*') {
      index++;
      if (options.optionalDirectory && pattern[index + 1] === '/') {
        tokens.push('globstar-directory');
        index++;
      } else {
        if (tokens[tokens.length - 1] !== 'globstar') tokens.push('globstar');
      }
    } else {
      tokens.push(char === '*' ? 'single-star' : char === '?' && options.question ? 'question' : char);
      if (char !== '*') minimumLength++;
    }
  }

  return value => {
    if (value.length < minimumLength) return false;
    let previous = new Uint8Array(value.length + 1);
    let next = new Uint8Array(value.length + 1);
    previous[0] = 1;
    if (options.unanchored) {
      for (let pos = 1; pos <= value.length; pos++) {
        if (value[pos - 1] === '/') previous[pos] = 1;
      }
    }
    for (const token of tokens) {
      let directoryPrefix = false;
      next[0] = token === 'single-star' || token === 'globstar' || token === 'globstar-directory'
        ? previous[0] : 0;
      for (let pos = 1; pos <= value.length; pos++) {
        const char = value[pos - 1];
        const globstarCanConsume = char !== '\n' && char !== '\r' && char !== '\u2028' && char !== '\u2029';
        switch (token) {
          case 'single-star':
            next[pos] = previous[pos] || (char !== '/' ? next[pos - 1] : 0);
            break;
          case 'globstar':
            next[pos] = previous[pos] || (globstarCanConsume ? next[pos - 1] : 0);
            break;
          case 'globstar-directory':
            next[pos] = previous[pos] ||
              (char === '/' && (directoryPrefix || (options.allowEmptyDirectory && previous[pos - 1])) ? 1 : 0);
            directoryPrefix = globstarCanConsume && (directoryPrefix || previous[pos - 1] === 1);
            break;
          default:
            next[pos] = (token === 'question' ? char !== '/' : token === char) ? previous[pos - 1] : 0;
        }
      }
      [previous, next] = [next, previous];
    }
    if (previous[value.length]) return true;
    if (options.descendants) {
      for (let pos = 0; pos < value.length; pos++) {
        if (previous[pos] && value[pos] === '/') return true;
      }
    }
    return false;
  };
}
